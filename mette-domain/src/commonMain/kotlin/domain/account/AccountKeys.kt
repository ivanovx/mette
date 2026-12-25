package org.mette.protocol.domain.account

import org.mette.crypto.CryptoSuite
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.PublicKeyBytes

/**
 * Публичният ключ на акаунта (Ed25519). Той е идентичността на ПОТРЕБИТЕЛЯ: доверието (TOFU) и сменената
 * идентичност се решават по него. Не участва в X3DH и сесиите: само подписва сертификатите на устройствата.
 */
public class AccountPublicKey(public val key: PublicKeyBytes) {
    override fun equals(other: Any?): Boolean = other is AccountPublicKey && key == other.key

    override fun hashCode(): Int = key.hashCode()

    override fun toString(): String = "AccountPublicKey($key)"
}

/** Ключът на акаунта с частната част. Държат го само одобрени устройства; използва се само за подписи. */
public class AccountKeyPair(public val signing: KeyPairBytes) : AutoCloseable {
    public val publicKey: AccountPublicKey get() = AccountPublicKey(signing.publicKey)

    /** Независимо копие; двете се затварят поотделно. */
    public fun copy(): AccountKeyPair = AccountKeyPair(KeyPairBytes(signing.privateKey.copy(), signing.publicKey))

    override fun close(): Unit = signing.close()

    public companion object {
        public fun generate(suite: CryptoSuite): AccountKeyPair = AccountKeyPair(suite.signer.generateKeyPair())
    }
}
