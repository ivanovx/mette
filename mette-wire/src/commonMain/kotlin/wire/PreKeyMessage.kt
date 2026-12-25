package org.mette.protocol.wire

import org.mette.crypto.DomainContext
import org.mette.crypto.DomainPurposes
import org.mette.crypto.MlKem768Encapsulation
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.ProtocolLimits
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.codec.peerAddress
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.account.DeviceCertificate
import org.mette.protocol.domain.session.PacketType
import org.mette.protocol.domain.session.WirePacket
import org.mette.protocol.domain.session.requireHandshakeShape

/**
 * Първото съобщение на инициатора (packetType = 2): носи X3DH данните плюс обикновено съобщение ([inner]).
 * Инициаторът го праща за ВСЯКО съобщение, докато не получи отговор (първото може да се изгуби).
 *
 * Идентичните ключове са на устройството на подателя; [certificate] доказва, че акаунтът му го е одобрил.
 * Подписът от Ed25519 ключа на устройството доказва притежание на подписващия ключ и вързва подателя, получателя
 * (адрес на устройството), registrationId, ключовете на устройството, ключа на акаунта, ефемерния ключ и
 * използваните prekey ids.
 *
 * Wire layout (big-endian):
 * ```
 * version u8 | suiteId u8 | packetType u8 (= 2) | sender address | registrationId u32
 * identitySigningKey[32] | identityDhKey[32] | accountKey[32] | certificateSignature[64] | ephemeralKey[32]
 * signedPreKeyId u32 | hasOneTimePreKey u8 (0|1) [ | oneTimePreKeyId u32 ]
 * [ V2: oneTimeMlKemPreKeyId u32 | mlKemCiphertext[1088] ]
 * [ V3: hasOneTimeMlKemPreKey u8 (0 = резервният ключ) [ | oneTimeMlKemPreKeyId u32 ] | mlKemCiphertext[1088] ]
 * signature[64] | lp(inner WirePacket)
 * ```
 */
public class PreKeyMessage(
    public val version: Int,
    public val suiteId: Int,
    public val sender: PeerAddress,
    public val registrationId: Int,
    public val identitySigningKey: PublicKeyBytes,
    public val identityDhKey: PublicKeyBytes,
    public val certificate: DeviceCertificate,
    public val ephemeralKey: PublicKeyBytes,
    public val signedPreKeyId: Int,
    public val oneTimePreKeyId: Int?,
    signature: ByteArray,
    public val inner: WirePacket,
    public val oneTimeMlKemPreKeyId: Int? = null,
    oneTimeMlKemCiphertext: ByteArray? = null,
) {
    private val signatureBytes: ByteArray = signature.copyOf()
    private val mlKemCiphertextBytes: ByteArray? = oneTimeMlKemCiphertext?.copyOf()

    init {
        requireHandshakeShape(version, oneTimeMlKemPreKeyId, mlKemCiphertextBytes)
        require(suiteId in 1..255) { "suiteId must be 1..255" }
        require(registrationId >= 0 && signedPreKeyId >= 0) { "ids must be non-negative" }
        require(oneTimePreKeyId == null || oneTimePreKeyId >= 0) { "oneTimePreKeyId must be non-negative" }
        require(signatureBytes.size == SIGNATURE_SIZE) { "signature must be $SIGNATURE_SIZE bytes" }
        require(inner.version == innerVersion(version) && inner.suiteId == suiteId) {
            "inner ratchet packet must match the handshake version and the suite"
        }
        require(oneTimeMlKemPreKeyId == null || oneTimeMlKemPreKeyId >= 0) {
            "oneTimeMlKemPreKeyId must be non-negative"
        }
        require(
            mlKemCiphertextBytes == null ||
                mlKemCiphertextBytes.size == MlKem768Encapsulation.CIPHERTEXT_SIZE,
        ) { "invalid ML-KEM-768 ciphertext size" }
    }

    public val signature: ByteArray get() = signatureBytes.copyOf()
    public val oneTimeMlKemCiphertext: ByteArray? get() = mlKemCiphertextBytes?.copyOf()

    public fun encode(): ByteArray {
        val w = BinaryWriter(608 + (mlKemCiphertextBytes?.size ?: 0) + inner.encodedSize)
        w.u8(version)
        w.u8(suiteId)
        w.u8(PacketType.PREKEY_MESSAGE.code)
        w.peerAddress(sender)
        w.u32(registrationId.toLong())
        w.bytes(identitySigningKey.copyBytes())
        w.bytes(identityDhKey.copyBytes())
        w.deviceCertificate(certificate)
        w.bytes(ephemeralKey.copyBytes())
        w.u32(signedPreKeyId.toLong())
        if (oneTimePreKeyId != null) {
            w.u8(1)
            w.u32(oneTimePreKeyId.toLong())
        } else {
            w.u8(0)
        }
        w.mlKemCiphertext(version, oneTimeMlKemPreKeyId, mlKemCiphertextBytes)
        w.bytes(signatureBytes)
        w.u32(inner.encodedSize.toLong())
        inner.writeTo(w)
        return w.toByteArray()
    }

    public companion object {
        public const val SIGNATURE_SIZE: Int = 64

        /** V1 и V2 се различават само по handshake-а; ratchet пакетът им е V1. */
        private fun innerVersion(version: Int): Int =
            if (version == ProtocolVersion.V3) ProtocolVersion.V3 else ProtocolVersion.V1

        private fun BinaryWriter.mlKemCiphertext(version: Int, oneTimeId: Int?, ciphertext: ByteArray?) {
            if (version == ProtocolVersion.V1) return
            if (version == ProtocolVersion.V3) u8(if (oneTimeId == null) 0 else 1)
            if (oneTimeId != null) u32(oneTimeId.toLong())
            bytes(checkNotNull(ciphertext))
        }

        public fun signingDomain(version: Int, suiteId: Int): DomainContext =
            DomainContext(version, DomainPurposes.PREKEY_MESSAGE, byteArrayOf(suiteId.toByte()))

        /** Каноничното съобщение, което инициаторът подписва. [recipient] е адресът на устройството на Боб. */
        public fun signedPayload(
            sender: PeerAddress,
            recipient: PeerAddress,
            registrationId: Int,
            identitySigningKey: PublicKeyBytes,
            identityDhKey: PublicKeyBytes,
            accountKey: AccountPublicKey,
            ephemeralKey: PublicKeyBytes,
            signedPreKeyId: Int,
            oneTimePreKeyId: Int?,
            oneTimeMlKemPreKeyId: Int? = null,
            oneTimeMlKemCiphertext: ByteArray? = null,
            version: Int = if (oneTimeMlKemPreKeyId == null) ProtocolVersion.V1 else ProtocolVersion.V2,
        ): ByteArray {
            requireHandshakeShape(version, oneTimeMlKemPreKeyId, oneTimeMlKemCiphertext)
            val w = BinaryWriter(288)
            w.peerAddress(sender)
            w.peerAddress(recipient)
            w.u32(registrationId.toLong())
            w.bytes(identitySigningKey.copyBytes())
            w.bytes(identityDhKey.copyBytes())
            w.bytes(accountKey.key.copyBytes())
            w.bytes(ephemeralKey.copyBytes())
            w.u32(signedPreKeyId.toLong())
            if (oneTimePreKeyId != null) {
                w.u8(1)
                w.u32(oneTimePreKeyId.toLong())
            } else {
                w.u8(0)
            }
            w.mlKemCiphertext(version, oneTimeMlKemPreKeyId, oneTimeMlKemCiphertext)
            return w.toByteArray()
        }

        public fun decode(bytes: ByteArray, limits: ProtocolLimits = ProtocolLimits.DEFAULT): PreKeyMessage {
            if (bytes.size > limits.maxPacketBytes) throw ProtocolError.MalformedPacket()
            val r = BinaryReader(bytes)
            val version = r.u8()
            if (version !in ProtocolVersion.V1..ProtocolVersion.V3) {
                throw ProtocolError.UnsupportedVersion(version)
            }
            val suiteId = r.u8()
            if (suiteId == 0) throw ProtocolError.MalformedPacket()
            if (r.u8() != PacketType.PREKEY_MESSAGE.code) throw ProtocolError.MalformedPacket()
            val sender = r.peerAddress()
            val registrationId = r.nonNegativeInt()
            val signingKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val dhKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val certificate = r.deviceCertificate()
            val ephemeral = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
            val signedPreKeyId = r.nonNegativeInt()
            val oneTimeId: Int? = when (r.u8()) {
                0 -> null
                1 -> r.nonNegativeInt()
                else -> throw ProtocolError.MalformedPacket()
            }
            val oneTimeMlKemId: Int? = when (version) {
                ProtocolVersion.V1 -> null
                ProtocolVersion.V2 -> r.nonNegativeInt()
                else -> when (r.u8()) {
                    0 -> null
                    1 -> r.nonNegativeInt()
                    else -> throw ProtocolError.MalformedPacket()
                }
            }
            val oneTimeMlKemCiphertext =
                if (version == ProtocolVersion.V1) null else r.bytes(MlKem768Encapsulation.CIPHERTEXT_SIZE)
            val signature = r.bytes(SIGNATURE_SIZE)
            val inner = WirePacket.decode(r.lengthPrefixed(limits.maxPacketBytes), limits)
            r.requireFullyConsumed()
            if (inner.version != innerVersion(version) || inner.suiteId != suiteId) throw ProtocolError.MalformedPacket()
            return PreKeyMessage(
                version, suiteId, sender, registrationId, signingKey, dhKey, certificate, ephemeral,
                signedPreKeyId, oneTimeId, signature, inner, oneTimeMlKemId, oneTimeMlKemCiphertext,
            )
        }
    }
}
