package org.mette.protocol.domain.account

import org.mette.crypto.CryptoSuite
import org.mette.protocol.PeerAddress

/** Резултат за новото устройство: неговият адрес и ключът на акаунта, с който то удостоверява собствения си ключ. */
public class ProvisionedIdentity(
    public val address: PeerAddress,
    public val account: AccountKeyPair,
) : AutoCloseable {
    /** Нов ключ за това устройство, удостоверен от акаунта. Устройството пази и копие на ключа на акаунта. */
    public fun createDeviceIdentity(suite: CryptoSuite): DeviceIdentity = DeviceIdentity.create(suite, address, account)

    override fun close(): Unit = account.close()
}
