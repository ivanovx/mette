package org.mette.protocol.storage

public class BlobEntry(public val key: String, value: ByteArray) {
    private val valueBytes: ByteArray = value.copyOf()

    public val value: ByteArray get() = valueBytes.copyOf()
}
