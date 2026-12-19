package org.mette.protocol.storage

public class BlobEntry private constructor(
    public val key: String,
    private val valueBytes: ByteArray,
    @Suppress("UNUSED_PARAMETER") owned: Unit,
) {
    public constructor(key: String, value: ByteArray) : this(key, value.copyOf(), Unit)

    public val value: ByteArray get() = valueBytes.copyOf()

    internal companion object {
        /** Без копие: [value] не бива да се променя след това. */
        fun adopt(key: String, value: ByteArray): BlobEntry = BlobEntry(key, value, Unit)
    }
}
