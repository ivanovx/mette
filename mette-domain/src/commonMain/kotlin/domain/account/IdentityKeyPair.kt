package org.mette.protocol.domain.account

import org.mette.crypto.CryptoSuite
import org.mette.crypto.KeyPairBytes

/**
 * Дългосрочна идентичност на УСТРОЙСТВОТО = два ключа (Ed25519 за подписи + X25519 за DH). Всяко устройство има свой;
 * с потребителя я връзва [DeviceCertificate] от ключа на акаунта ([AccountKeyPair]).
 */
public class IdentityKeyPair(
    public val signing: KeyPairBytes,
    public val dh: KeyPairBytes,
) : AutoCloseable {
    public val publicKeys: IdentityPublicKeys get() = IdentityPublicKeys(signing.publicKey, dh.publicKey)

    override fun close() {
        signing.close()
        dh.close()
    }

    public companion object {
        public fun generate(suite: CryptoSuite): IdentityKeyPair =
            IdentityKeyPair(suite.signer.generateKeyPair(), suite.keyAgreement.generateKeyPair())
    }
}
