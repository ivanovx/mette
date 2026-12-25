package org.mette.protocol.domain.keys

import org.mette.crypto.KeyPairBytes

public class OneTimePreKeyRecord(
    public val id: Int,
    public val keyPair: KeyPairBytes,
) : AutoCloseable {
    override fun close(): Unit = keyPair.close()
}
