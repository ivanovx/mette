package org.mette.protocol.domain.account

import org.mette.crypto.CryptoSuite
import org.mette.crypto.DomainContext
import org.mette.crypto.DomainPurposes
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.PeerAddress
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.codec.peerAddress

/**
 * Подписът на акаунта ([accountKey]), че устройството с адрес `device` използва идентичните ключове `keys`.
 * Така ключът на устройството се връзва с потребителя, без устройството да държи ключа на акаунта.
 *
 * Подписаното съобщение (домейн [SIGNING_DOMAIN]):
 * ```
 * device address | deviceSigningKey[32] | deviceDhKey[32]
 * ```
 * Обратната връзка (устройството потвърждава акаунта) е в подписите на устройството: bundle-ът и
 * PreKeyMessage включват [accountKey] в подписаното от тях съдържание.
 */
public class DeviceCertificate(public val accountKey: AccountPublicKey, signature: ByteArray) {
    private val signatureBytes: ByteArray = signature.copyOf()

    init {
        require(signatureBytes.size == SIGNATURE_SIZE) { "certificate signature must be $SIGNATURE_SIZE bytes" }
    }

    public val signature: ByteArray get() = signatureBytes.copyOf()

    override fun equals(other: Any?): Boolean =
        other is DeviceCertificate && accountKey == other.accountKey && signatureBytes.contentEquals(other.signatureBytes)

    override fun hashCode(): Int = 31 * accountKey.hashCode() + signatureBytes.contentHashCode()

    public companion object {
        public const val SIGNATURE_SIZE: Int = 64

        /** Акаунтът [account] удостоверява, че [device] използва [keys]. */
        public fun issue(
            suite: CryptoSuite,
            account: AccountKeyPair,
            device: PeerAddress,
            keys: IdentityPublicKeys,
        ): DeviceCertificate {
            val signature = suite.signer.sign(account.signing.privateKey, statement(device, keys), SIGNING_DOMAIN)
            return DeviceCertificate(account.publicKey, signature)
        }

        /**
         * Домейнът не съдържа suite: ключовете на устройството са Ed25519/X25519 във всеки suite и едно
         * устройство публикува bundle-и в няколко suite-а с един и същ сертификат.
         */
        public val SIGNING_DOMAIN: DomainContext = DomainContext(ProtocolVersion.V1, DomainPurposes.DEVICE_CERTIFICATE)

        public fun statement(device: PeerAddress, keys: IdentityPublicKeys): ByteArray {
            val w = BinaryWriter(128)
            w.peerAddress(device)
            w.bytes(keys.signingKey.copyBytes())
            w.bytes(keys.dhKey.copyBytes())
            return w.toByteArray()
        }
    }
}
