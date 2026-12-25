package org.mette.protocol.domain.account

import org.mette.crypto.CryptoSuite
import org.mette.protocol.PeerAddress

/**
 * Идентичността на ТОВА устройство: собствените му ключове ([keys], за X3DH/PQXDH и подписите на prekey-ите),
 * сертификатът от акаунта и — само на одобрени устройства — ключът на акаунта ([account]).
 */
public class DeviceIdentity(
    public val keys: IdentityKeyPair,
    public val certificate: DeviceCertificate,
    public val account: AccountKeyPair? = null,
) : AutoCloseable {
    init {
        require(account == null || account.publicKey == certificate.accountKey) {
            "account key does not match the device certificate"
        }
    }

    public val accountKey: AccountPublicKey get() = certificate.accountKey

    override fun close() {
        keys.close()
        account?.close()
    }

    public companion object {
        /** Нов ключ за устройството [address], удостоверен от [account]. [account] остава на извикващия. */
        public fun create(suite: CryptoSuite, address: PeerAddress, account: AccountKeyPair): DeviceIdentity {
            val keys = IdentityKeyPair.generate(suite)
            val certificate = DeviceCertificate.issue(suite, account, address, keys.publicKeys)
            return DeviceIdentity(keys, certificate, account.copy())
        }

        /** Нов акаунт с първото му устройство [address]. */
        public fun newAccount(suite: CryptoSuite, address: PeerAddress): DeviceIdentity =
            AccountKeyPair.generate(suite).use { create(suite, address, it) }
    }
}
