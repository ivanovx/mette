package org.mette.protocol.domain.trust

import org.mette.crypto.Bytes
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.Sha512
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.account.IdentityPublicKeys

/**
 * Safety number, съвместим със Signal (libsignal `NumericFingerprintGenerator`, displayable fingerprint).
 * Проверен срещу публичния тестов вектор на libsignal (виж SafetyNumberTest).
 *
 * За всяка страна:
 * ```
 * key33 = 0x05 || identityKey[32]                     (Signal сериализира Curve25519 ключ с type byte 0x05)
 * h0    = u16be(0) || key33 || stableIdentifier        (fingerprint version = 0)
 * h(i+1)= SHA-512(h(i) || key33)                       (5200 итерации)
 * цифри = 6 x ( big-endian число от 5 байта на h (първите 30 байта) mod 100000, допълнено до 5 цифри )
 * ```
 * Двата 30-цифрени низа се подреждат лексикографски и се слепват.
 *
 * ВАЖНО за реална съвместимост със Signal клиент:
 *  - [stableIdentifier] е байтовете, които ползва приложението (при Signal: E.164 номер като UTF-8 или ACI);
 *  - ключът трябва да е Curve25519 идентичният ключ, какъвто е в Signal. В нашия модел това е
 *    `IdentityPublicKeys.dhKey` (X25519), НЕ Ed25519 `signingKey` — Ed25519 ключ дава други цифри.
 */
public class SafetyNumberGenerator(
    private val sha512: Sha512,
    private val iterations: Int = DEFAULT_ITERATIONS,
) {
    init {
        require(iterations >= 1) { "iterations must be positive" }
    }

    public fun fingerprint(stableIdentifier: ByteArray, identityKey: PublicKeyBytes): String {
        val key33 = Bytes.concat(byteArrayOf(DJB_TYPE), identityKey.copyBytes())
        return digits(FINGERPRINT_VERSION, key33, stableIdentifier)
    }

    /**
     * Отпечатък върху ДВАТА идентични ключа. [generate] покрива само X25519 ключа (заради съвместимостта със Signal),
     * така че подменен Ed25519 ключ не променя онези цифри. Не е съвместим със Signal; двете страни трябва да
     * ползват един и същи вариант.
     */
    public fun identityFingerprint(stableIdentifier: ByteArray, identity: IdentityPublicKeys): String {
        return digits(IDENTITY_FINGERPRINT_VERSION, keyMaterial(identity), stableIdentifier)
    }

    /** Safety number върху пълните идентичности — препоръчителният вариант за Mette клиенти. */
    public fun generateForIdentities(
        localStableIdentifier: ByteArray,
        localIdentity: IdentityPublicKeys,
        remoteStableIdentifier: ByteArray,
        remoteIdentity: IdentityPublicKeys,
    ): SafetyNumber =
        combine(
            identityFingerprint(localStableIdentifier, localIdentity),
            identityFingerprint(remoteStableIdentifier, remoteIdentity),
        )

    /** Цифрите за сверяване при свързване на устройство; отделна версия => никога не съвпадат със safety number. */
    internal fun linkingCode(transcript: ByteArray, account: AccountPublicKey): String =
        digits(LINKING_CODE_VERSION, Bytes.concat(byteArrayOf(ED25519_TYPE), account.key.copyBytes()), transcript)

    private fun keyMaterial(identity: IdentityPublicKeys): ByteArray =
        Bytes.concat(
            byteArrayOf(DJB_TYPE), identity.dhKey.copyBytes(), byteArrayOf(ED25519_TYPE), identity.signingKey.copyBytes(),
        )

    private fun digits(version: Int, keyMaterial: ByteArray, stableIdentifier: ByteArray): String {
        val h = sha512.iterate(Bytes.concat(Bytes.u16be(version), keyMaterial, stableIdentifier), keyMaterial, iterations)
        val out = StringBuilder(DIGITS_PER_PARTY)
        for (chunk in 0 until CHUNKS) {
            var v = 0L
            for (j in 0 until CHUNK_BYTES) v = (v shl 8) or (h[chunk * CHUNK_BYTES + j].toLong() and 0xFF)
            out.append((v % MODULUS).toString().padStart(DIGITS_PER_CHUNK, '0'))
        }
        return out.toString()
    }

    public fun generate(
        localStableIdentifier: ByteArray,
        localIdentityKey: PublicKeyBytes,
        remoteStableIdentifier: ByteArray,
        remoteIdentityKey: PublicKeyBytes,
    ): SafetyNumber {
        return combine(
            fingerprint(localStableIdentifier, localIdentityKey),
            fingerprint(remoteStableIdentifier, remoteIdentityKey),
        )
    }

    private fun combine(local: String, remote: String): SafetyNumber =
        SafetyNumber(if (local <= remote) local + remote else remote + local)

    /** Удобство: stable identifier като UTF-8 низ (напр. E.164 номер). */
    public fun generate(
        localStableIdentifier: String,
        localIdentityKey: PublicKeyBytes,
        remoteStableIdentifier: String,
        remoteIdentityKey: PublicKeyBytes,
    ): SafetyNumber =
        generate(
            localStableIdentifier.encodeToByteArray(), localIdentityKey,
            remoteStableIdentifier.encodeToByteArray(), remoteIdentityKey,
        )

    public companion object {
        public const val DEFAULT_ITERATIONS: Int = 5_200
        private const val FINGERPRINT_VERSION = 0
        private const val IDENTITY_FINGERPRINT_VERSION = 1
        private const val LINKING_CODE_VERSION = 2
        private const val DJB_TYPE: Byte = 0x05
        private const val ED25519_TYPE: Byte = 0x06
        private const val CHUNKS = 6
        private const val CHUNK_BYTES = 5
        private const val DIGITS_PER_CHUNK = 5
        private const val DIGITS_PER_PARTY = CHUNKS * DIGITS_PER_CHUNK
        private const val MODULUS = 100_000L
    }
}
