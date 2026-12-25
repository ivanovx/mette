package org.mette.protocol.domain.keys

import org.mette.crypto.MlKem768KeyPair

public class OneTimeMlKemPreKeyRecord(
    public val id: Int,
    public val keyPair: MlKem768KeyPair,
) : AutoCloseable {
    init {
        require(id >= 0) { "id must be non-negative" }
    }

    override fun close(): Unit = keyPair.close()
}
