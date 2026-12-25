package org.mette.protocol.domain.session

import org.mette.crypto.AeadCipher
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.InternalMetteApi
import org.mette.protocol.codec.BinaryWriter

/**
 * Каноничен формат (version 1), всичко big-endian:
 *
 * ```
 * offset size field
 * 0      1    version            (= 1)
 * 1      1    suiteId            (1..255)
 * 2      1    packetType         (1 = MESSAGE)
 * 3      32   ratchetKey         (DHs public, X25519)
 * 35     4    previousCounter    (PN, u32)
 * 39     4    counter            (N, u32)
 * 43     4    ciphertextLength   (u32, >= 16)
 * 47     n    ciphertext || tag
 * ```
 *
 * Кодирането и строгото парсване са в `org.mette.protocol.wire` (`encode`/`decode`); тук остава каноничният header,
 * защото той влиза в AAD.
 *
 * Първите 43 байта са "header" и влизат в AAD. Nonce НЕ се предава — извлича се от message key.
 *
 * Version 3 вмъква между counter и ciphertextLength `salt[16]` и [PostQuantumHeader]; и те са част от header-а. Солта е
 * случайна и участва в извода на ключа и nonce-а, така че дори възстановено старо състояние (backup, snapshot) не
 * повтаря двойка ключ/nonce.
 */
public class WirePacket private constructor(
    public val version: Int,
    public val suiteId: Int,
    public val packetType: PacketType,
    public val ratchetKey: PublicKeyBytes,
    public val previousCounter: Long,
    public val counter: Long,
    /** Вътрешните буфери без копие — само за четене в модула. */
    internal val saltBytes: ByteArray?,
    /** Само във V3; иначе [PostQuantumHeader.EMPTY]. */
    public val postQuantum: PostQuantumHeader,
    @InternalMetteApi
    public val ciphertextBytes: ByteArray,
) {
    /** Пакет без V3 полета. */
    public constructor(
        version: Int,
        suiteId: Int,
        packetType: PacketType,
        ratchetKey: PublicKeyBytes,
        previousCounter: Long,
        counter: Long,
        ciphertext: ByteArray,
    ) : this(
        version, suiteId, packetType, ratchetKey, previousCounter, counter,
        null, PostQuantumHeader.EMPTY, ciphertext.copyOf(),
    )

    init {
        require(version in 0..255) { "version must fit in one byte" }
        require(suiteId in 1..255) { "suiteId must be 1..255" }
        require(packetType == PacketType.MESSAGE) { "WirePacket carries MESSAGE only" }
        require(previousCounter in 0..MAX_COUNTER) { "previousCounter out of range" }
        require(counter in 0..MAX_COUNTER) { "counter out of range" }
        require((version == ProtocolVersion.V3) == (saltBytes != null)) { "version 3 packets carry a salt" }
        require(saltBytes == null || saltBytes.size == SALT_SIZE) { "salt must be $SALT_SIZE bytes" }
        require(ciphertextBytes.size >= AeadCipher.TAG_SIZE) { "ciphertext shorter than the AEAD tag" }
    }

    public val ciphertext: ByteArray get() = ciphertextBytes.copyOf()

    public val salt: ByteArray? get() = saltBytes?.copyOf()

    /** Канонични header байтове — точно това се подава в AAD. */
    public fun headerBytes(): ByteArray =
        encodeHeader(version, suiteId, packetType, ratchetKey, previousCounter, counter, saltBytes, postQuantum)

    @InternalMetteApi
    public val encodedSize: Int get() = headerSize(saltBytes, postQuantum) + 4 + ciphertextBytes.size

    override fun equals(other: Any?): Boolean =
        other is WirePacket &&
            headerBytes().contentEquals(other.headerBytes()) &&
            ciphertextBytes.contentEquals(other.ciphertextBytes)

    override fun hashCode(): Int = 31 * headerBytes().contentHashCode() + ciphertextBytes.contentHashCode()

    override fun toString(): String = "WirePacket(v=$version, suite=$suiteId, type=$packetType, pn=$previousCounter, n=$counter)"

    public companion object {
        /** Размер на V1 header-а; V3 добавя сол и [PostQuantumHeader]. */
        public const val HEADER_SIZE: Int = 3 + PublicKeyBytes.SIZE + 4 + 4
        public const val MAX_COUNTER: Long = 0xFFFF_FFFFL
        public const val SALT_SIZE: Int = 16

        private fun headerSize(salt: ByteArray?, postQuantum: PostQuantumHeader): Int =
            if (salt == null) HEADER_SIZE else HEADER_SIZE + salt.size + postQuantum.encodedSize

        /** Поема собствеността върху [ciphertext] и [salt] (без копие); извикващият не бива да ги ползва повече. */
        @InternalMetteApi
        public fun adopt(
            version: Int,
            suiteId: Int,
            packetType: PacketType,
            ratchetKey: PublicKeyBytes,
            previousCounter: Long,
            counter: Long,
            salt: ByteArray?,
            postQuantum: PostQuantumHeader,
            ciphertext: ByteArray,
        ): WirePacket =
            WirePacket(version, suiteId, packetType, ratchetKey, previousCounter, counter, salt, postQuantum, ciphertext)

        /** Позволява header (и оттам AAD) да се изчисли ПРЕДИ да съществува ciphertext. */
        public fun encodeHeader(
            version: Int,
            suiteId: Int,
            packetType: PacketType,
            ratchetKey: PublicKeyBytes,
            previousCounter: Long,
            counter: Long,
            salt: ByteArray? = null,
            postQuantum: PostQuantumHeader = PostQuantumHeader.EMPTY,
        ): ByteArray {
            val w = BinaryWriter(headerSize(salt, postQuantum))
            w.u8(version)
            w.u8(suiteId)
            w.u8(packetType.code)
            w.bytes(ratchetKey.copyBytes())
            w.u32(previousCounter)
            w.u32(counter)
            if (salt != null) {
                w.bytes(salt)
                postQuantum.writeTo(w)
            }
            return w.toByteArray()
        }
    }
}
