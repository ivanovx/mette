package org.mette.protocol.domain.handshake

import org.mette.crypto.CryptoSuite
import org.mette.crypto.DomainContext
import org.mette.crypto.DomainPurposes
import org.mette.crypto.MlKem768Encapsulation
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SecretBytes
import org.mette.protocol.InternalMetteApi
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.codec.peerAddress
import org.mette.protocol.domain.account.IdentityKeyPair
import org.mette.protocol.domain.keys.PreKeyBundle

/**
 * V2/V3 handshake композиция: смесва X3DH резултата и ML-KEM-768 секрета (към еднократен или, във V3, към резервния
 * ключ на signed prekey-а) чрез версиониран KDF, обвързан с transcript.
 */
@InternalMetteApi
public class PqXdh(
    private val suite: CryptoSuite,
    private val x3dh: X3dh,
) {
    public class Initiation(
        public val secret: SecretBytes,
        public val ephemeral: org.mette.crypto.KeyPairBytes,
        public val mlKemCiphertext: ByteArray,
    )

    public fun initiate(
        identity: IdentityKeyPair,
        bundle: PreKeyBundle,
        sender: PeerAddress,
        senderRegistrationId: Int,
    ): Initiation {
        val mlKem = suite.mlKem768 ?: throw ProtocolError.PostQuantumUnavailable()
        val publicKey = bundle.oneTimeMlKemPreKey ?: bundle.lastResortMlKemPreKey ?: throw ProtocolError.HandshakeFailed()
        val classical = x3dh.initiate(identity, bundle)
        try {
            val encapsulation = mlKem.encapsulate(publicKey)
            try {
                val info = transcript(
                    bundle.version, sender, bundle.address, senderRegistrationId, bundle.registrationId,
                    identity.signing.publicKey, identity.dh.publicKey, bundle.identityDhKey,
                    classical.ephemeral.publicKey, bundle.signedPreKeyId, bundle.signedPreKey,
                    bundle.oneTimePreKeyId, bundle.oneTimeMlKemPreKeyId, publicKey, encapsulation.ciphertext,
                )
                val secret = mix(bundle.version, classical.secret, encapsulation.sharedSecret, info)
                return Initiation(secret, classical.ephemeral, encapsulation.ciphertext)
            } finally {
                encapsulation.sharedSecret.wipe()
            }
        } catch (t: Throwable) {
            classical.ephemeral.close()
            throw t
        } finally {
            classical.secret.wipe()
        }
    }

    public fun respond(
        version: Int,
        classicalSecret: SecretBytes,
        ciphertext: ByteArray,
        privateKey: SecretBytes,
        sender: PeerAddress,
        recipient: PeerAddress,
        senderRegistrationId: Int,
        recipientRegistrationId: Int,
        senderSigningKey: PublicKeyBytes,
        senderIdentityDhKey: PublicKeyBytes,
        recipientIdentityDhKey: PublicKeyBytes,
        ephemeralKey: PublicKeyBytes,
        signedPreKeyId: Int,
        signedPreKey: PublicKeyBytes,
        oneTimePreKeyId: Int?,
        oneTimeMlKemPreKeyId: Int?,
        mlKemPublicKey: org.mette.crypto.MlKem768PublicKey,
    ): SecretBytes {
        val mlKem = suite.mlKem768 ?: throw ProtocolError.PostQuantumUnavailable()
        if (ciphertext.size != MlKem768Encapsulation.CIPHERTEXT_SIZE) throw ProtocolError.HandshakeFailed()
        val kemSecret = mlKem.decapsulate(ciphertext, privateKey)
        try {
            val info = transcript(
                version, sender, recipient, senderRegistrationId, recipientRegistrationId,
                senderSigningKey, senderIdentityDhKey, recipientIdentityDhKey, ephemeralKey,
                signedPreKeyId, signedPreKey, oneTimePreKeyId, oneTimeMlKemPreKeyId,
                mlKemPublicKey, ciphertext,
            )
            return mix(version, classicalSecret, kemSecret, info)
        } finally {
            kemSecret.wipe()
        }
    }

    private fun mix(version: Int, classical: SecretBytes, kem: SecretBytes, info: ByteArray): SecretBytes {
        val inputBytes = ByteArray(64)
        try {
            classical.withBytes { it.copyInto(inputBytes, 0) }
            kem.withBytes { it.copyInto(inputBytes, 32) }
            val input = SecretBytes.adopt(inputBytes.copyOf())
            try {
                return suite.kdf.derive(
                    input,
                    DomainContext(version, DomainPurposes.PQXDH_SECRET, info),
                    MlKem768Encapsulation.SHARED_SECRET_SIZE,
                )
            } finally {
                input.wipe()
            }
        } finally {
            inputBytes.fill(0)
        }
    }

    private fun transcript(
        version: Int,
        sender: PeerAddress,
        recipient: PeerAddress,
        senderRegistrationId: Int,
        recipientRegistrationId: Int,
        senderSigningKey: PublicKeyBytes,
        senderIdentityDhKey: PublicKeyBytes,
        recipientIdentityDhKey: PublicKeyBytes,
        ephemeralKey: PublicKeyBytes,
        signedPreKeyId: Int,
        signedPreKey: PublicKeyBytes,
        oneTimePreKeyId: Int?,
        oneTimeMlKemPreKeyId: Int?,
        mlKemPublicKey: org.mette.crypto.MlKem768PublicKey,
        ciphertext: ByteArray,
    ): ByteArray {
        val w = BinaryWriter(2048)
        w.u8(suite.suiteId)
        w.peerAddress(sender)
        w.peerAddress(recipient)
        w.u32(senderRegistrationId.toLong())
        w.u32(recipientRegistrationId.toLong())
        w.bytes(senderSigningKey.copyBytes())
        w.bytes(senderIdentityDhKey.copyBytes())
        w.bytes(recipientIdentityDhKey.copyBytes())
        w.bytes(ephemeralKey.copyBytes())
        w.u32(signedPreKeyId.toLong())
        w.bytes(signedPreKey.copyBytes())
        if (oneTimePreKeyId == null) {
            w.u8(0)
        } else {
            w.u8(1)
            w.u32(oneTimePreKeyId.toLong())
        }
        if (version == ProtocolVersion.V3) w.u8(if (oneTimeMlKemPreKeyId == null) 0 else 1)
        if (oneTimeMlKemPreKeyId != null) w.u32(oneTimeMlKemPreKeyId.toLong())
        w.bytes(mlKemPublicKey.copyBytes())
        w.bytes(ciphertext)
        return w.toByteArray()
    }
}
