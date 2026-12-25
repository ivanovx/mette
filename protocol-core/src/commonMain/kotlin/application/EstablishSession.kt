package org.mette.protocol.application

import org.mette.crypto.CryptoException
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.SecretBytes
import org.mette.protocol.EstablishedSession
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.domain.account.IdentityKeyPair
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.session.PendingPreKey
import org.mette.protocol.domain.session.RatchetChain
import org.mette.protocol.domain.session.SessionRecord
import org.mette.protocol.domain.session.SessionStarts
import org.mette.protocol.domain.session.SessionState
import org.mette.protocol.domain.trust.PreKeyBundleValidator
import org.mette.protocol.domain.trust.TrustDecision
import org.mette.protocol.wire.PreKeyBundle
import org.mette.protocol.wire.PreKeyMessage

/**
 * Инициаторска страна: валидира bundle-а (§6.2), прави X3DH/PQXDH и създава сесия. Първото съобщение към peer-а
 * ще бъде [PreKeyMessage]. Съществуваща сесия се архивира, не се губи.
 */
internal class EstablishSession(private val context: EngineContext) {
    private val validator = PreKeyBundleValidator(context.suite, context.identities, context.bundlePolicy)

    suspend operator fun invoke(peer: PeerAddress, bundle: PreKeyBundle): EstablishedSession {
        val identities = context.identities
        val validated = validator.validate(peer, bundle, context.nowMillis())
        val local = identities.getLocalAddress()
        context.identityChanges.requireAcceptable(validated.trust, peer, local)
        val identity = identities.getLocalIdentity()
        val registrationId = identities.getRegistrationId()
        return context.withPeerLock(peer) {
            val session = try {
                createInitiatorSession(local, peer, bundle, identity, registrationId)
            } catch (e: CryptoException.InvalidPublicKey) {
                throw ProtocolError.InvalidPublicKey(e)
            }
            val existing = context.sessions.load(peer)
            val record = existing?.withNewCurrent(session, context.limits.maxArchivedSessions) ?: SessionRecord(session)
            try {
                if (validated.trust != TrustDecision.TRUSTED && peer.userId != local.userId) {
                    identities.recordIdentityIfAccepted(
                        peer.userId,
                        IdentityPublicKeys(bundle.identitySigningKey, bundle.identityDhKey),
                        context.identityChanges.mayChangeIdentity(peer, local),
                    )
                }
                context.sessions.saveAtomic(peer, record)
            } finally {
                record.close()
                existing?.close()
            }
            EstablishedSession(session.sessionId, validated.trust)
        }
    }

    private fun createInitiatorSession(
        local: PeerAddress,
        peer: PeerAddress,
        bundle: PreKeyBundle,
        identity: IdentityKeyPair,
        registrationId: Int,
    ): SessionState {
        val suite = context.suite
        val initiationSecret: SecretBytes
        val ephemeral: KeyPairBytes
        val mlKemCiphertext: ByteArray?
        if (bundle.version == ProtocolVersion.V1) {
            val initiation = context.x3dh.initiate(identity, bundle)
            initiationSecret = initiation.secret
            ephemeral = initiation.ephemeral
            mlKemCiphertext = null
        } else {
            val initiation = context.pqXdh.initiate(identity, bundle, local, registrationId)
            initiationSecret = initiation.secret
            ephemeral = initiation.ephemeral
            mlKemCiphertext = initiation.mlKemCiphertext
        }
        val ephemeralPublic = ephemeral.publicKey
        ephemeral.close()
        val ratchetKey = try {
            suite.keyAgreement.generateKeyPair()
        } catch (t: Throwable) {
            initiationSecret.wipe()
            throw t
        }
        val step = try {
            val dh = suite.keyAgreement.agree(ratchetKey.privateKey, bundle.signedPreKey)
            try {
                context.ratchet.kdf(bundle.version).rootStep(initiationSecret, dh)
            } finally {
                dh.wipe()
            }
        } catch (t: Throwable) {
            ratchetKey.close()
            throw t
        } finally {
            initiationSecret.wipe()
        }
        val payload = PreKeyMessage.signedPayload(
            local, peer, registrationId, identity.signing.publicKey, identity.dh.publicKey,
            ephemeralPublic, bundle.signedPreKeyId, bundle.oneTimePreKeyId,
            bundle.oneTimeMlKemPreKeyId, mlKemCiphertext, bundle.version,
        )
        val signature = try {
            suite.signer.sign(
                identity.signing.privateKey, payload, PreKeyMessage.signingDomain(bundle.version, suite.suiteId),
            )
        } catch (t: Throwable) {
            ratchetKey.close()
            step.close()
            throw t
        }
        return SessionState(
            sessionId = SessionStarts.newSessionId(suite),
            remote = peer,
            remoteRegistrationId = bundle.registrationId,
            localIdentityDhKey = identity.dh.publicKey,
            remoteIdentityDhKey = bundle.identityDhKey,
            baseKey = ephemeralPublic,
            rootKey = step.rootKey,
            dhSelf = ratchetKey,
            dhRemote = bundle.signedPreKey,
            sendChain = RatchetChain(step.chainKey, 0),
            recvChain = null,
            previousSendChainLength = 0L,
            pending = PendingPreKey(
                ephemeralPublic, bundle.signedPreKeyId, bundle.oneTimePreKeyId, signature, registrationId,
                bundle.oneTimeMlKemPreKeyId, mlKemCiphertext, bundle.version,
            ),
            postQuantum = SessionStarts.newPostQuantumRatchet(bundle.version, chainsSinceKey = 0),
        )
    }
}
