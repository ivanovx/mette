package org.mette.crypto

public interface HmacSha256 {
    public fun mac(key: ByteArray, data: ByteArray): ByteArray
}
