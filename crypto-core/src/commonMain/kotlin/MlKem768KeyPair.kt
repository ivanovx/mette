package org.mette.crypto

/** ML-KEM-768 key pair whose private material is explicitly wiped when closed. */
public class MlKem768KeyPair(
    public val publicKey: MlKem768PublicKey,
    public val privateKey: SecretBytes,
) : AutoCloseable {
    init {
        require(privateKey.size == PRIVATE_KEY_SIZE) {
            "ML-KEM-768 private key must be $PRIVATE_KEY_SIZE bytes"
        }
    }

    override fun close(): Unit = privateKey.wipe()

    public companion object {
        public const val PRIVATE_KEY_SIZE: Int = 2400
    }
}
