package org.mette.protocol

public class OneTimePreKeyUpload(public val id: Int, publicKey: ByteArray) {
    private val keyBytes: ByteArray = publicKey.copyOf()

    public val publicKey: ByteArray get() = keyBytes.copyOf()
}
