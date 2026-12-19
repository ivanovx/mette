package org.mette.crypto

/**
 * Неизменяем дескриптор на домейна: (версия, предназначение, контекст, сол).
 *
 * Каноничното кодиране е с изрични дължини (big-endian), така че различни тройки никога не
 * дават един и същи байт низ (напр. purpose="ab"+ctx="c" ≠ purpose="a"+ctx="bc").
 */
public class DomainContext(
    public val protocolVersion: Int,
    public val purpose: String,
    contextInfo: ByteArray = ByteArray(0),
    salt: ByteArray? = null,
) {
    private val purposeBytes: ByteArray = purpose.encodeToByteArray()
    private val contextInfoBytes: ByteArray = contextInfo.copyOf()
    private val saltBytes: ByteArray? = salt?.copyOf()

    init {
        require(protocolVersion in 0..255) { 
            "protocolVersion must fit in one byte" 
        }

        require(purposeBytes.isNotEmpty() && purposeBytes.size <= 255) { 
            "purpose must be 1..255 bytes" 
        }
    }

    internal fun saltOrNull(): ByteArray? = saltBytes

    public val contextInfo: ByteArray get() = contextInfoBytes.copyOf()
    
    public val salt: ByteArray? get() = saltBytes?.copyOf()

    /** Каноничното кодиране, изчислено веднъж; само за четене в модула. */
    internal val encodedInfo: ByteArray = Bytes.concat(
        INFO_MAGIC,
        byteArrayOf(protocolVersion.toByte()),
        Bytes.u16be(purposeBytes.size),
        purposeBytes,
        Bytes.u32be(contextInfoBytes.size),
        contextInfoBytes)

    /** Каноничен `info` вход за HKDF. */
    public fun encodeInfo(): ByteArray = encodedInfo.copyOf()

    /** Домейн-свързан вход за подпис: подписът не може да бъде пренесен в друг контекст. */
    public fun signingPayload(message: ByteArray): ByteArray =
        Bytes.concat(SIG_MAGIC, encodedInfo, Bytes.u32be(message.size), message)

    /** Занулява вътрешното копие на солта (ако е чувствителна, напр. root key). */
    public fun wipe() {
        saltBytes?.fill(0)
    }

    private companion object {
        val INFO_MAGIC: ByteArray = "starken-e2ee/info".encodeToByteArray()
        val SIG_MAGIC: ByteArray = "starken-e2ee/sig".encodeToByteArray()
    }
}
