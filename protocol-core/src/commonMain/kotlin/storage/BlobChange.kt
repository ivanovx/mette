package org.mette.protocol.storage

/** [value] = null означава изтриване. */
public class BlobChange(public val table: String, public val key: String, value: ByteArray?) {
    private val valueBytes: ByteArray? = value?.copyOf()

    public val value: ByteArray? get() = valueBytes?.copyOf()
}
