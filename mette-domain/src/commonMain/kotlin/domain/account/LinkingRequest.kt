package org.mette.protocol.domain.account

import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.codec.BinaryWriter

/**
 * Заявка от новото устройство (съдържанието на QR кода). Фиксиран размер: 122 байта.
 *
 * Съдържа публичните ключове на устройството ([deviceKeys]): основното устройство ги удостоверява с ключа на акаунта,
 * без новото да получава този ключ.
 */
public class LinkingRequest(
    public val version: Int,
    public val suiteId: Int,
    public val ephemeralKey: PublicKeyBytes,
    public val deviceKeys: IdentityPublicKeys,
    linkId: ByteArray,
    public val createdAtMillis: Long,
) {
    private val linkIdBytes: ByteArray = linkId.copyOf()

    init {
        require(version in 0..255) { "version must fit in one byte" }
        require(suiteId in 1..255) { "suiteId must be 1..255" }
        require(linkIdBytes.size == LINK_ID_SIZE) { "linkId must be $LINK_ID_SIZE bytes" }
        require(createdAtMillis >= 0) { "createdAtMillis must be non-negative" }
    }

    public val linkId: ByteArray get() = linkIdBytes.copyOf()

    /**
     * version u8 | suiteId u8 | ephemeralKey[32] | deviceSigningKey[32] | deviceDhKey[32] | linkId[16] | createdAtMillis u64
     *
     * Каноничен encoding: влиза в кода за потвърждение при свързване. Парсването е в `org.mette.protocol.wire`.
     */
    public fun encode(): ByteArray {
        val w = BinaryWriter(ENCODED_SIZE)
        w.u8(version)
        w.u8(suiteId)
        w.bytes(ephemeralKey.copyBytes())
        w.bytes(deviceKeys.signingKey.copyBytes())
        w.bytes(deviceKeys.dhKey.copyBytes())
        w.bytes(linkIdBytes)
        w.u64(createdAtMillis)
        return w.toByteArray()
    }

    public companion object {
        public const val LINK_ID_SIZE: Int = 16
        public const val ENCODED_SIZE: Int = 2 + 3 * PublicKeyBytes.SIZE + LINK_ID_SIZE + 8
    }
}
