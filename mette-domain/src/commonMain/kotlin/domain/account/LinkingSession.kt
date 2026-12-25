package org.mette.protocol.domain.account

import org.mette.crypto.CryptoException
import org.mette.crypto.CryptoSuite
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.ProtocolError
import org.mette.protocol.domain.trust.requireValidCertificate

/**
 * Еднократна сесия на свързване. Държи ефемерния ключ (зануллява се след успех или [close]) и собствените ключове на
 * новото устройство (при успех минават в [ProvisionedIdentity], иначе се занулляват при [close]).
 */
public class LinkingSession internal constructor(
    private val suite: CryptoSuite,
    private val ephemeral: KeyPairBytes,
    private val deviceKeys: IdentityKeyPair,
    public val request: LinkingRequest,
) : AutoCloseable {
    private var finished = false

    /**
     * Дешифрира плика и проверява, че сертификатът в него удостоверява ключовете на това устройство за получения адрес. Това НЕ доказва кой я е изпратил — за това служи сверяването на
     * [PendingLink.verificationCode], едва след което [PendingLink.confirm] я предава. При грешка сесията остава отворена (може да дойде верен
     * плик); при успех е завършена и повторно извикване дава [IllegalStateException].
     */
    public fun accept(envelope: ProvisioningEnvelope): PendingLink {
        check(!finished) { "linking session already finished" }
        if (envelope.version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(envelope.version)
        if (envelope.suiteId != suite.suiteId) throw ProtocolError.ProvisioningFailed()

        val shared = try {
            suite.keyAgreement.agree(ephemeral.privateKey, envelope.senderEphemeralKey)
        } catch (e: CryptoException.InvalidPublicKey) {
            throw ProtocolError.ProvisioningFailed(e)
        }
        val material = try {
            provisioningKeys(suite, shared, request.linkId, request.ephemeralKey, envelope.senderEphemeralKey)
        } finally {
            shared.wipe()
        }
        val aad = provisioningAad(
            envelope.version, envelope.suiteId, request.linkId, request.ephemeralKey, envelope.senderEphemeralKey,
        )
        val plaintext = try {
            suite.aead.decrypt(material.aeadKey, material.nonce, envelope.ciphertext, aad)
        } catch (e: CryptoException.AeadAuthenticationFailed) {
            throw ProtocolError.ProvisioningFailed(e)
        } finally {
            material.close()
        }
        val (address, certificate) = try {
            decodePayload(plaintext)
        } finally {
            plaintext.fill(0)
        }
        try {
            suite.requireValidCertificate(certificate, address, deviceKeys.publicKeys)
        } catch (e: ProtocolError.InvalidSignature) {
            throw ProtocolError.ProvisioningFailed(e)
        }
        val code = linkVerificationCode(suite, request, envelope, certificate.accountKey)
        finished = true
        ephemeral.close()
        return PendingLink(code, ProvisionedIdentity(address, DeviceIdentity(deviceKeys, certificate)))
    }

    override fun close() {
        if (!finished) deviceKeys.close()
        finished = true
        ephemeral.close()
    }
}
