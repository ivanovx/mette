package org.mette.protocol.domain.account

import org.mette.crypto.CryptoException
import org.mette.crypto.CryptoSuite
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.ProtocolError
import org.mette.protocol.wire.LinkingRequest
import org.mette.protocol.wire.ProvisioningEnvelope

/** Еднократна сесия на свързване; ефемерният таен ключ се зануллява след успех или [close]. */
public class LinkingSession internal constructor(
    private val suite: CryptoSuite,
    private val ephemeral: KeyPairBytes,
    public val request: LinkingRequest,
) : AutoCloseable {
    private var finished = false

    /**
     * Дешифрира и валидира получената идентичност. Това НЕ доказва кой я е изпратил — за това служи сверяването на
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
        val decoded = try {
            decodePayload(plaintext)
        } finally {
            plaintext.fill(0)
        }
        val code = try {
            decoded.second.verifyConsistency(suite)
            linkVerificationCode(suite, request, envelope, decoded.second.publicKeys)
        } catch (e: Throwable) {
            decoded.second.close()
            throw e
        }
        finished = true
        ephemeral.close()
        return PendingLink(code, ProvisionedIdentity(decoded.first, decoded.second))
    }

    override fun close() {
        finished = true
        ephemeral.close()
    }
}
