package org.mette.protocol.domain.keys

import org.mette.crypto.KeyPairBytes

public class SignedPreKeyRecord(
    public val id: Int,
    public val keyPair: KeyPairBytes,
    public val timestampMillis: Long,
    signature: ByteArray,
    /** Ако го има, signed prekey-ят е подписан в домейн V3 и се публикува само във V3 bundle. */
    public val lastResortMlKem: LastResortMlKemPreKey? = null,
) : AutoCloseable {
    private val signatureBytes: ByteArray = signature.copyOf()

    public val signature: ByteArray get() = signatureBytes.copyOf()

    override fun close() {
        keyPair.close()
        lastResortMlKem?.close()
    }
}
