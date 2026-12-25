package org.mette.protocol.domain.handshake

import org.mette.crypto.Bytes
import org.mette.crypto.CryptoSuite
import org.mette.crypto.DomainContext
import org.mette.crypto.DomainPurposes
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SecretBytes
import org.mette.protocol.InternalMetteApi
import org.mette.protocol.domain.account.IdentityKeyPair
import org.mette.protocol.domain.keys.OneTimePreKeyRecord
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.keys.SignedPreKeyRecord

/**
 * X3DH (Signal spec): със IK = идентичен X25519 ключ, EK = ефемерен ключ на инициатора, SPK/OPK = prekeys на Боб:
 *
 * ```
 * DH1 = DH(IK_A, SPK_B)   DH2 = DH(EK_A, IK_B)   DH3 = DH(EK_A, SPK_B)   [DH4 = DH(EK_A, OPK_B)]
 * SK  = HKDF( 0xFF*32 || DH1 || DH2 || DH3 [|| DH4] )   домейн X3DH_SECRET, контекст = suite, IK_A, IK_B, EK_A, SPK_B, [OPK_B]
 * ```
 * Контекстът вързва всички публични входове към SK (допълва AD с идентичните ключове в AAD).
 * Нискоредови/невалидни публични ключове дават [org.mette.crypto.CryptoException.InvalidPublicKey] от `agree`.
 */
@InternalMetteApi
public class X3dh(private val suite: CryptoSuite) {
    /** [ephemeral] е нужен само заради публичния му ключ — извикващият го затваря. */
    public class Initiation(public val secret: SecretBytes, public val ephemeral: KeyPairBytes)

    public fun initiate(identity: IdentityKeyPair, bundle: PreKeyBundle): Initiation {
        val ephemeral = suite.keyAgreement.generateKeyPair()
        val dhs = ArrayList<SecretBytes>()
        try {
            dhs += suite.keyAgreement.agree(identity.dh.privateKey, bundle.signedPreKey)
            dhs += suite.keyAgreement.agree(ephemeral.privateKey, bundle.identityDhKey)
            dhs += suite.keyAgreement.agree(ephemeral.privateKey, bundle.signedPreKey)
            bundle.oneTimePreKey?.let { dhs += suite.keyAgreement.agree(ephemeral.privateKey, it) }
            val secret = derive(
                dhs, identity.dh.publicKey, bundle.identityDhKey, ephemeral.publicKey,
                bundle.signedPreKey, bundle.oneTimePreKey,
            )
            return Initiation(secret, ephemeral)
        } catch (t: Throwable) {
            ephemeral.close()
            throw t
        } finally {
            dhs.forEach { it.wipe() }
        }
    }

    public fun respond(
        identity: IdentityKeyPair,
        signedPreKey: SignedPreKeyRecord,
        oneTimePreKey: OneTimePreKeyRecord?,
        remoteIdentityDhKey: PublicKeyBytes,
        remoteEphemeralKey: PublicKeyBytes,
    ): SecretBytes {
        val dhs = ArrayList<SecretBytes>()
        try {
            dhs += suite.keyAgreement.agree(signedPreKey.keyPair.privateKey, remoteIdentityDhKey)
            dhs += suite.keyAgreement.agree(identity.dh.privateKey, remoteEphemeralKey)
            dhs += suite.keyAgreement.agree(signedPreKey.keyPair.privateKey, remoteEphemeralKey)
            oneTimePreKey?.let { dhs += suite.keyAgreement.agree(it.keyPair.privateKey, remoteEphemeralKey) }
            return derive(
                dhs, remoteIdentityDhKey, identity.dh.publicKey, remoteEphemeralKey,
                signedPreKey.keyPair.publicKey, oneTimePreKey?.keyPair?.publicKey,
            )
        } finally {
            dhs.forEach { it.wipe() }
        }
    }

    private fun derive(
        dhs: List<SecretBytes>,
        initiatorIdentityDh: PublicKeyBytes,
        responderIdentityDh: PublicKeyBytes,
        ephemeral: PublicKeyBytes,
        signedPreKey: PublicKeyBytes,
        oneTimePreKey: PublicKeyBytes?,
    ): SecretBytes {
        val ikm = ByteArray(BLOCK * (1 + dhs.size))
        ikm.fill(0xFF.toByte(), 0, BLOCK)
        dhs.forEachIndexed { i, dh ->
            check(dh.size == BLOCK) { "unexpected DH output size" }
            dh.withBytes { it.copyInto(ikm, BLOCK * (1 + i)) }
        }
        val info = Bytes.concat(
            byteArrayOf(suite.suiteId.toByte()),
            initiatorIdentityDh.copyBytes(),
            responderIdentityDh.copyBytes(),
            ephemeral.copyBytes(),
            signedPreKey.copyBytes(),
            byteArrayOf(if (oneTimePreKey == null) 0 else 1),
            oneTimePreKey?.copyBytes() ?: ByteArray(0),
        )
        val input = SecretBytes.adopt(ikm)
        try {
            return suite.kdf.derive(input, DomainContext(ProtocolVersion.V1, DomainPurposes.X3DH_SECRET, info), BLOCK)
        } finally {
            input.wipe()
        }
    }

    private companion object {
        const val BLOCK = 32
    }
}
