package org.mette.protocol.storage

/** [value] = null означава изтриване. */
public class BlobChange private constructor(
    public val table: String,
    public val key: String,
    private val valueBytes: ByteArray?,
    @Suppress("UNUSED_PARAMETER") owned: Unit,
) {
    public constructor(table: String, key: String, value: ByteArray?) : this(table, key, value?.copyOf(), Unit)

    public val value: ByteArray? get() = valueBytes?.copyOf()

    internal companion object {
        /** Без копие: [value] не бива да се променя след това. */
        fun adopt(table: String, key: String, value: ByteArray?): BlobChange = BlobChange(table, key, value, Unit)
    }
}
