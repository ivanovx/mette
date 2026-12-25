package org.mette.protocol.domain.account

import org.mette.protocol.PeerAddress

/** Резултат за новото устройство: неговият адрес и споделената идентичност на потребителя. */
public class ProvisionedIdentity(
    public val address: PeerAddress,
    public val identity: IdentityKeyPair,
) : AutoCloseable {
    override fun close(): Unit = identity.close()
}
