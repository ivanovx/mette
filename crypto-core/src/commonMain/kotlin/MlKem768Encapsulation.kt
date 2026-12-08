package org.mette.crypto

/** Result of ML-KEM-768 encapsulation. */
public class MlKem768Encapsulation(
    ciphertext: ByteArray,
    public val sharedSecret: SecretBytes,
) {
    private val data: ByteArray = ciphertext.also {
        require(it.size == CIPHERTEXT_SIZE) {
            "ML-KEM-768 ciphertext must be $CIPHERTEXT_SIZE bytes"
        }
    }.copyOf()

    init {
        require(sharedSecret.size == SHARED_SECRET_SIZE) {
            "ML-KEM-768 shared secret must be $SHARED_SECRET_SIZE bytes"
        }
    }

    public val ciphertext: ByteArray get() = data.copyOf()

    public companion object {
        public const val CIPHERTEXT_SIZE: Int = 1088
        public const val SHARED_SECRET_SIZE: Int = 32
    }
}
