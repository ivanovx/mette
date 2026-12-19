package org.mette.crypto

public interface HmacSha256 {
    public fun mac(key: ByteArray, data: ByteArray): ByteArray

    /**
     * Няколко MAC-а под ЕДИН ключ: [block] получава функция `data -> mac`, валидна само докато трае извикването.
     * Провайдърите го предефинират, за да подготвят ключа само веднъж.
     */
    public fun <R> withKey(key: ByteArray, block: (mac: (ByteArray) -> ByteArray) -> R): R =
        block { data -> mac(key, data) }
}
