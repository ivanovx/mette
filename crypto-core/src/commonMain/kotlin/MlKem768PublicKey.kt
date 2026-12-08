package org.mette.crypto

/** Immutable ML-KEM-768 public key. */
public class MlKem768PublicKey(bytes: ByteArray) {
    private val data: ByteArray = bytes.also {
        require(it.size == PUBLIC_KEY_SIZE) {
            "ML-KEM-768 public key must be $PUBLIC_KEY_SIZE bytes"
        }
    }.copyOf()

    public val size: Int get() = data.size

    public fun copyBytes(): ByteArray = data.copyOf()

    override fun equals(other: Any?): Boolean =
        other is MlKem768PublicKey && ConstantTime.contentEquals(data, other.data)

    override fun hashCode(): Int = data.contentHashCode()

    override fun toString(): String = "MlKem768PublicKey(size=$size)"

    public companion object {
        public const val PUBLIC_KEY_SIZE: Int = 1184
    }
}
