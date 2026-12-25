package org.mette.protocol.application

import org.mette.crypto.CryptoException
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.ReceivedMessage
import org.mette.protocol.application.port.VolatilePreKeyRepository
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.handshake.HandshakeKeys
import org.mette.protocol.domain.session.SessionRecord
import org.mette.protocol.domain.session.SessionStarts
import org.mette.protocol.domain.session.SessionState
import org.mette.protocol.domain.session.SkippedKeyPut
import org.mette.protocol.domain.trust.TrustDecision
import org.mette.protocol.domain.trust.requireValidCertificate
import org.mette.protocol.domain.trust.requireValidSignature
import org.mette.protocol.wire.PreKeyMessage

/**
 * Отговаряща страна на X3DH/PQXDH: приема [PreKeyMessage], който започва нова сесия. Сесията, пропуснатите ключове,
 * консумирането на prekey-ите и доверието се записват в една транзакция и само след успешен AEAD. Извиква се под
 * ключалката на peer-а.
 */
internal class AcceptPreKeyMessage(private val context: EngineContext, private val committer: SessionCommitter) {
    suspend operator fun invoke(
        local: PeerAddress,
        from: PeerAddress,
        existing: SessionRecord?,
        message: PreKeyMessage,
        appContext: ByteArray,
        delivery: DeliveryRequest?,
        reportsTrust: Boolean,
    ): ReceivedMessage = withPreKeyLocks(message) {
        acceptNewSession(local, from, existing, message, appContext, delivery, reportsTrust)
    }

    private suspend fun acceptNewSession(
        local: PeerAddress,
        from: PeerAddress,
        existing: SessionRecord?,
        message: PreKeyMessage,
        appContext: ByteArray,
        delivery: DeliveryRequest?,
        reportsTrust: Boolean,
    ): ReceivedMessage {
        val suite = context.suite
        val identities = context.identities
        val preKeys = context.preKeys
        val transactions = if (context.volatile) null else context.transactions()

        // 1) подпис на инициатора, вързан към НАШЕТО устройство
        val payload = PreKeyMessage.signedPayload(
            message.sender, local, message.registrationId, message.identitySigningKey, message.identityDhKey,
            message.certificate.accountKey, message.ephemeralKey, message.signedPreKeyId, message.oneTimePreKeyId,
            message.oneTimeMlKemPreKeyId, message.oneTimeMlKemCiphertext, message.version,
        )
        suite.requireValidSignature(
            message.identitySigningKey, payload, message.signature,
            PreKeyMessage.signingDomain(message.version, message.suiteId),
        )

        // 2) устройството е одобрено от акаунта, на който подателят се представя
        suite.requireValidCertificate(
            message.certificate, message.sender, IdentityPublicKeys(message.identitySigningKey, message.identityDhKey),
        )

        // 3) доверие (по потребител, върху ключа на акаунта); нищо не се записва преди успех
        val remoteKeys = message.certificate.accountKey
        val trust = identities.evaluateTrust(from.userId, remoteKeys)
        val allowChangedIdentity = reportsTrust && context.identityChanges.mayChangeIdentity(from, local)
        if (trust == TrustDecision.UNTRUSTED_CHANGED_KEY && !allowChangedIdentity) throw ProtocolError.UntrustedIdentity()

        // 4-5) нашите prekeys (само четене) и X3DH
        val acquired = ArrayList<AutoCloseable>(3)
        val initial = try {
            respondToHandshake(local, from, message, acquired)
        } finally {
            acquired.forEach { it.close() } // prekey записите са независими копия и не са нужни след X3DH
        }

        // 6) дешифриране на вътрешното съобщение; при грешка нищо не е променено и one-time prekey-ят остава
        val outcome = try {
            context.ratchet.decrypt(local, initial, message.inner, appContext)
        } finally {
            initial.close()
        }
        try {
            val state = checkNotNull(outcome.newState)
            val puts = outcome.skipped.map { SkippedKeyPut(state.sessionId, it.keyId, it.number, it.seed) }
            val record = existing?.withNewCurrent(state.copy(), context.limits.maxArchivedSessions)
                ?: SessionRecord(state.copy())
            val handshake = HandshakeKeys(
                message.signedPreKeyId, message.oneTimePreKeyId, message.oneTimeMlKemPreKeyId, message.ephemeralKey,
            )
            var committedTrust = trust
            try {
                if (transactions != null) {
                    val ownAccount = from.userId == local.userId
                    // собствената идентичност не е в таблицата на отдалечените; тя не се сменя
                    val ownKeys = if (ownAccount) identities.getLocalIdentity().accountKey else null
                    committedTrust = transactions.transaction { tx ->
                        // доверието се проверява наново в транзакцията: друг handshake може да го е променил
                        val current = TrustDecision.of(ownKeys ?: tx.remoteIdentity(from.userId), remoteKeys)
                        if (delivery != null && tx.inbox.isRepeated(from, delivery)) return@transaction current
                        if (current == TrustDecision.UNTRUSTED_CHANGED_KEY && !allowChangedIdentity) {
                            throw ProtocolError.UntrustedIdentity()
                        }
                        tx.acceptHandshake(handshake)
                        tx.applySkippedKeys(puts, emptyList())
                        tx.saveSession(from, record)
                        if (!ownAccount && current != TrustDecision.TRUSTED) tx.recordRemoteIdentity(from.userId, remoteKeys)
                        if (delivery != null) tx.inbox.storePending(from, delivery, outcome.plaintext)
                        current
                    }
                } else {
                    (preKeys as VolatilePreKeyRepository).acceptHandshake(handshake)
                    if (trust != TrustDecision.TRUSTED && from.userId != local.userId) {
                        committedTrust = identities.recordIdentityIfAccepted(from.userId, remoteKeys, allowChangedIdentity)
                    }
                    committer.apply(from, record, puts, emptyList())
                }
            } finally {
                record.close()
            }
            return ReceivedMessage(outcome.plaintext, committedTrust)
        } finally {
            outcome.close()
        }
    }

    /**
     * Смята началното състояние на отговарящата страна, без да консумира нищо (това става след успешен AEAD).
     * Заредените prekeys се добавят в [acquired]; извикващият ги затваря и при грешка.
     */
    private suspend fun respondToHandshake(
        local: PeerAddress,
        from: PeerAddress,
        message: PreKeyMessage,
        acquired: MutableList<AutoCloseable>,
    ): SessionState {
        val preKeys = context.preKeys
        val identities = context.identities
        val signedPreKey = preKeys.loadSignedPreKey(message.signedPreKeyId) ?: throw ProtocolError.KeyExpiredOrRotated()
        acquired += signedPreKey
        // V3 prekey е подписан само за V3 bundle: друго съчетание значи подправен или остарял handshake
        if ((message.version == ProtocolVersion.V3) != (signedPreKey.lastResortMlKem != null)) throw ProtocolError.HandshakeFailed()
        val oneTimeId = message.oneTimePreKeyId
        val oneTimePreKey = if (oneTimeId == null) null else preKeys.loadOneTimePreKey(oneTimeId) ?: throw ProtocolError.HandshakeFailed()
        oneTimePreKey?.let { acquired += it }
        val oneTimeMlKemId = message.oneTimeMlKemPreKeyId
        val oneTimeMlKemPreKey = if (oneTimeMlKemId == null) null
        else preKeys.loadOneTimeMlKemPreKey(oneTimeMlKemId) ?: throw ProtocolError.HandshakeFailed()
        oneTimeMlKemPreKey?.let { acquired += it }

        val identity = identities.getLocalIdentity().keys
        val classicalSecret = try {
            context.x3dh.respond(identity, signedPreKey, oneTimePreKey, message.identityDhKey, message.ephemeralKey)
        } catch (e: CryptoException.InvalidPublicKey) {
            throw ProtocolError.InvalidPublicKey(e)
        }
        val mlKemKeyPair = oneTimeMlKemPreKey?.keyPair ?: signedPreKey.lastResortMlKem?.keyPair
        val mlKemCiphertext = message.oneTimeMlKemCiphertext
        val secret = if (mlKemKeyPair == null || mlKemCiphertext == null) {
            classicalSecret
        } else {
            classicalSecret.use {
                context.pqXdh.respond(
                    message.version,
                    it,
                    mlKemCiphertext,
                    mlKemKeyPair.privateKey,
                    message.sender,
                    local,
                    message.registrationId,
                    identities.getRegistrationId(),
                    message.identitySigningKey,
                    message.identityDhKey,
                    identity.dh.publicKey,
                    message.ephemeralKey,
                    message.signedPreKeyId,
                    signedPreKey.keyPair.publicKey,
                    oneTimeId,
                    oneTimeMlKemId,
                    mlKemKeyPair.publicKey,
                )
            }
        }
        return SessionState(
            sessionId = SessionStarts.newSessionId(context.suite),
            remote = from,
            remoteRegistrationId = message.registrationId,
            localIdentityDhKey = identity.dh.publicKey,
            remoteIdentityDhKey = message.identityDhKey,
            baseKey = message.ephemeralKey,
            rootKey = secret,
            dhSelf = KeyPairBytes(signedPreKey.keyPair.privateKey.copy(), signedPreKey.keyPair.publicKey),
            dhRemote = null,
            sendChain = null,
            recvChain = null,
            previousSendChainLength = 0L,
            pending = null,
            // интервалът е „изтекъл“: още първият отговор обявява ML-KEM ключ
            postQuantum = SessionStarts.newPostQuantumRatchet(message.version, context.limits.postQuantumRatchetInterval),
        )
    }

    /** Един one-time prekey не може да бъде приет от два паралелни handshake-а с различни peer-и. */
    private suspend fun <T> withPreKeyLocks(message: PreKeyMessage, block: suspend () -> T): T {
        val keys = buildList {
            message.oneTimePreKeyId?.let { add("one-time-classical:$it") }
            message.oneTimeMlKemPreKeyId?.let { add("one-time-mlkem:$it") }
        }
        suspend fun acquire(index: Int): T =
            if (index == keys.size) block()
            else context.withLock(keys[index]) { acquire(index + 1) }
        return acquire(0)
    }
}
