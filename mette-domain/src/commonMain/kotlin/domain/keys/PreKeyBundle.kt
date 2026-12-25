package org.mette.protocol.domain.keys

import org.mette.crypto.DomainContext
import org.mette.crypto.DomainPurposes
import org.mette.crypto.MlKem768PublicKey
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.PeerAddress
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.codec.peerAddress
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.account.DeviceCertificate

/**
 * Публичен prekey bundle за асинхронен X3DH.
 *
 * Идентичните ключове са на УСТРОЙСТВОТО; [certificate] доказва, че акаунтът го е одобрил за [address].
 * Подписът на signed prekey-а от Ed25519 ключа на устройството покрива адреса, registrationId, DH ключа на
 * устройството, ключа на акаунта и signed prekey-а (с id и timestamp). Ключът на акаунта е в подписа, за да не може
 * сървърът да закачи ключовете на устройството към друг акаунт. Във V1 класическият one-time prekey не е подписан;
 * във V2 еднократният ML-KEM ключ има отделен подпис, вързан към адреса, registrationId, устройството и акаунта.
 *
 * Кодирането и парсването са в `org.mette.protocol.wire` (`encode`/`decode`). Wire layout (v1, big-endian):
 * ```
 * version u8 | suiteId u8 | address | registrationId u32 | identitySigningKey[32] | identityDhKey[32]
 * accountKey[32] | certificateSignature[64]
 * signedPreKeyId u32 | signedPreKey[32] | timestampMillis u64 | signature[64]
 * hasOneTimePreKey u8 (0|1) [ | oneTimePreKeyId u32 | oneTimePreKey[32] ]
 * [ V2: oneTimeMlKemPreKeyId u32 | oneTimeMlKemPreKey[1184] | oneTimeMlKemSignature[64] ]
 * [ V3: 1 u8 | както V2,  или  0 u8 | lastResortMlKemPreKey[1184] | lastResortSignature[64] ]
 * ```
 */
public class PreKeyBundle(
    public val version: Int,
    public val suiteId: Int,
    public val address: PeerAddress,
    public val registrationId: Int,
    public val identitySigningKey: PublicKeyBytes,
    public val identityDhKey: PublicKeyBytes,
    public val certificate: DeviceCertificate,
    public val signedPreKeyId: Int,
    public val signedPreKey: PublicKeyBytes,
    public val signedPreKeyTimestampMillis: Long,
    signedPreKeySignature: ByteArray,
    public val oneTimePreKeyId: Int? = null,
    public val oneTimePreKey: PublicKeyBytes? = null,
    public val oneTimeMlKemPreKeyId: Int? = null,
    public val oneTimeMlKemPreKey: MlKem768PublicKey? = null,
    oneTimeMlKemPreKeySignature: ByteArray? = null,
    /** Само V3: резервният ключ, когато няма еднократен. Id-то му е [signedPreKeyId]. */
    public val lastResortMlKemPreKey: MlKem768PublicKey? = null,
    lastResortMlKemPreKeySignature: ByteArray? = null,
) {
    private val lastResortSignatureBytes: ByteArray? = lastResortMlKemPreKeySignature?.copyOf()
    private val signatureBytes: ByteArray = signedPreKeySignature.copyOf()
    private val mlKemSignatureBytes: ByteArray? = oneTimeMlKemPreKeySignature?.copyOf()

    init {
        require(version in ProtocolVersion.V1..ProtocolVersion.V3) { "unsupported prekey bundle version" }
        require(suiteId in 1..255) { "suiteId must be 1..255" }
        require(registrationId >= 0) { "registrationId must be non-negative" }
        require(signedPreKeyId >= 0) { "signedPreKeyId must be non-negative" }
        require(signedPreKeyTimestampMillis >= 0) { "timestamp must be non-negative" }
        require(signatureBytes.size == SIGNATURE_SIZE) { "signature must be $SIGNATURE_SIZE bytes" }
        require((oneTimePreKeyId == null) == (oneTimePreKey == null)) { "one-time prekey id and key go together" }
        require(oneTimePreKeyId == null || oneTimePreKeyId >= 0) { "oneTimePreKeyId must be non-negative" }
        require((oneTimeMlKemPreKeyId == null) == (oneTimeMlKemPreKey == null)) { "one-time ML-KEM prekey id and key go together" }
        require((oneTimeMlKemPreKeyId == null) == (mlKemSignatureBytes == null)) { "one-time ML-KEM prekey and signature go together" }
        require(oneTimeMlKemPreKeyId == null || oneTimeMlKemPreKeyId >= 0) { "oneTimeMlKemPreKeyId must be non-negative" }
        require(mlKemSignatureBytes == null || mlKemSignatureBytes.size == SIGNATURE_SIZE) {
            "ML-KEM prekey signature must be $SIGNATURE_SIZE bytes"
        }
        require((lastResortMlKemPreKey == null) == (lastResortSignatureBytes == null)) {
            "last-resort ML-KEM prekey and signature go together"
        }
        require(lastResortSignatureBytes == null || lastResortSignatureBytes.size == SIGNATURE_SIZE) {
            "last-resort ML-KEM prekey signature must be $SIGNATURE_SIZE bytes"
        }
        when (version) {
            ProtocolVersion.V1 -> require(oneTimeMlKemPreKeyId == null && lastResortMlKemPreKey == null) {
                "version 1 bundles carry no ML-KEM prekey"
            }
            ProtocolVersion.V2 -> require(oneTimeMlKemPreKeyId != null && lastResortMlKemPreKey == null) {
                "version 2 bundles require exactly one signed one-time ML-KEM prekey"
            }
            else -> require((oneTimeMlKemPreKeyId == null) != (lastResortMlKemPreKey == null)) {
                "version 3 bundles carry either a one-time or the last-resort ML-KEM prekey"
            }
        }
    }

    public val signedPreKeySignature: ByteArray get() = signatureBytes.copyOf()
    public val oneTimeMlKemPreKeySignature: ByteArray?
        get() = mlKemSignatureBytes?.copyOf()

    public val lastResortMlKemPreKeySignature: ByteArray?
        get() = lastResortSignatureBytes?.copyOf()

    /** Добавя класически one-time prekey; той не е подписан, затова не засяга подписите. */
    public fun withOneTimePreKey(id: Int, key: PublicKeyBytes): PreKeyBundle {
        require(oneTimePreKeyId == null) { "bundle already carries a one-time prekey" }
        return PreKeyBundle(
            version, suiteId, address, registrationId, identitySigningKey, identityDhKey, certificate, signedPreKeyId,
            signedPreKey, signedPreKeyTimestampMillis, signatureBytes, id, key,
            oneTimeMlKemPreKeyId, oneTimeMlKemPreKey, mlKemSignatureBytes, lastResortMlKemPreKey, lastResortSignatureBytes,
        )
    }

    /** Добавя еднократен ML-KEM ключ: V1 става V2, а във V3 той заменя резервния ключ. */
    public fun withOneTimeMlKemPreKey(upload: OneTimeMlKemPreKeyUpload): PreKeyBundle {
        require(oneTimeMlKemPreKeyId == null) { "bundle already carries a one-time ML-KEM prekey" }
        return PreKeyBundle(
            if (version == ProtocolVersion.V1) ProtocolVersion.V2 else version,
            suiteId, address, registrationId, identitySigningKey, identityDhKey, certificate, signedPreKeyId,
            signedPreKey, signedPreKeyTimestampMillis, signatureBytes, oneTimePreKeyId, oneTimePreKey,
            upload.id, upload.publicKey, upload.signature,
        )
    }

    /** Каноничното съобщение, което е подписано. */
    public fun signedPayload(): ByteArray =
        signedPayload(
            address, registrationId, identitySigningKey, identityDhKey, certificate.accountKey,
            signedPreKeyId, signedPreKey, signedPreKeyTimestampMillis,
        )

    public fun oneTimeMlKemSignedPayload(): ByteArray {
        val id = checkNotNull(oneTimeMlKemPreKeyId)
        val key = checkNotNull(oneTimeMlKemPreKey)
        return oneTimeMlKemSignedPayload(
            address, registrationId, identitySigningKey, identityDhKey, certificate.accountKey, id, key,
        )
    }

    public companion object {
        public const val SIGNATURE_SIZE: Int = 64
        public const val MAX_ENCODED_BYTES: Int = 4096

        /** Домейнът на подписа: версия, предназначение и suite (против cross-suite повторна употреба). */
        public fun signingDomain(version: Int, suiteId: Int): DomainContext =
            DomainContext(version, DomainPurposes.SIGNED_PREKEY, byteArrayOf(suiteId.toByte()))

        /**
         * Домейнът на signed prekey-а в bundle с версия [bundleVersion]. V3 има свой, затова сървърът не може да
         * представи V3 prekey като V1/V2 и така да махне постквантовата защита.
         */
        public fun signedPreKeyDomain(bundleVersion: Int, suiteId: Int): DomainContext =
            signingDomain(if (bundleVersion == ProtocolVersion.V3) ProtocolVersion.V3 else ProtocolVersion.V1, suiteId)

        /** Payload-ът е [oneTimeMlKemSignedPayload] с id = signedPreKeyId; различава ги домейнът. */
        public fun lastResortMlKemSigningDomain(suiteId: Int): DomainContext =
            DomainContext(ProtocolVersion.V3, DomainPurposes.LAST_RESORT_ML_KEM_PREKEY, byteArrayOf(suiteId.toByte()))

        public fun oneTimeMlKemSigningDomain(suiteId: Int): DomainContext =
            DomainContext(
                ProtocolVersion.V2,
                DomainPurposes.SIGNED_ML_KEM_PREKEY,
                byteArrayOf(suiteId.toByte()),
            )

        public fun oneTimeMlKemSignedPayload(
            address: PeerAddress,
            registrationId: Int,
            identitySigningKey: PublicKeyBytes,
            identityDhKey: PublicKeyBytes,
            accountKey: AccountPublicKey,
            keyId: Int,
            key: MlKem768PublicKey,
        ): ByteArray {
            val w = BinaryWriter(160 + MlKem768PublicKey.PUBLIC_KEY_SIZE)
            w.peerAddress(address)
            w.u32(registrationId.toLong())
            w.bytes(identitySigningKey.copyBytes())
            w.bytes(identityDhKey.copyBytes())
            w.bytes(accountKey.key.copyBytes())
            w.u32(keyId.toLong())
            w.bytes(key.copyBytes())
            return w.toByteArray()
        }

        public fun signedPayload(
            address: PeerAddress,
            registrationId: Int,
            identitySigningKey: PublicKeyBytes,
            identityDhKey: PublicKeyBytes,
            accountKey: AccountPublicKey,
            signedPreKeyId: Int,
            signedPreKey: PublicKeyBytes,
            timestampMillis: Long,
        ): ByteArray {
            val w = BinaryWriter(224)
            w.peerAddress(address)
            w.u32(registrationId.toLong())
            w.bytes(identitySigningKey.copyBytes())
            w.bytes(identityDhKey.copyBytes())
            w.bytes(accountKey.key.copyBytes())
            w.u32(signedPreKeyId.toLong())
            w.bytes(signedPreKey.copyBytes())
            w.u64(timestampMillis)
            return w.toByteArray()
        }
    }
}
