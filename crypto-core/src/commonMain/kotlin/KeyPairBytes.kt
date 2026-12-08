package org.mette.crypto

public class KeyPairBytes(
    public val privateKey: SecretBytes,
    public val publicKey: PublicKeyBytes) : AutoCloseable {
        
    override fun close(): Unit = privateKey.wipe()
}
