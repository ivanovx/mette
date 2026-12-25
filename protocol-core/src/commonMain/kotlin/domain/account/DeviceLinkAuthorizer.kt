package org.mette.protocol.domain.account

import org.mette.crypto.CryptoException
import org.mette.crypto.CryptoSuite
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.wire.LinkingRequest
import org.mette.protocol.wire.ProvisioningEnvelope

/** Страна на ОСНОВНОТО устройство. */
public class DeviceLinkAuthorizer(
    private val suite: CryptoSuite,
    private val maxRequestAgeMillis: Long = 5L * 60 * 1000,
    private val maxClockSkewMillis: Long = 60L * 1000,
) {
    init {
        require(maxRequestAgeMillis >= 1 && maxClockSkewMillis >= 0)
    }

    /**
     * Шифрова [identity] за устройството, изпратило [request], и му определя адрес
     * (`primary.userId`, [assignedDeviceId]). Идентификаторът на устройството обикновено идва от сървъра.
     */
    public fun authorize(
        request: LinkingRequest,
        identity: IdentityKeyPair,
        primary: PeerAddress,
        assignedDeviceId: Int,
        nowMillis: Long,
    ): ProvisioningEnvelope {
        require(assignedDeviceId >= 0 && assignedDeviceId != primary.deviceId) { "invalid assignedDeviceId" }
        if (request.version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(request.version)
        if (request.suiteId != suite.suiteId) throw ProtocolError.ProvisioningFailed()
        val age = nowMillis - request.createdAtMillis
        if (age < -maxClockSkewMillis || age > maxRequestAgeMillis) throw ProtocolError.ProvisioningFailed()

        val senderEphemeral = suite.keyAgreement.generateKeyPair()
        try {
            val shared = try {
                suite.keyAgreement.agree(senderEphemeral.privateKey, request.ephemeralKey)
            } catch (e: CryptoException.InvalidPublicKey) {
                throw ProtocolError.ProvisioningFailed(e)
            }
            val material = try {
                provisioningKeys(suite, shared, request.linkId, request.ephemeralKey, senderEphemeral.publicKey)
            } finally {
                shared.wipe()
            }
            val plaintext = encodePayload(PeerAddress(primary.userId, assignedDeviceId), identity)
            try {
                val aad = provisioningAad(
                    ProtocolVersion.V1, suite.suiteId, request.linkId, request.ephemeralKey, senderEphemeral.publicKey,
                )
                val ciphertext = suite.aead.encrypt(material.aeadKey, material.nonce, plaintext, aad)
                return ProvisioningEnvelope(ProtocolVersion.V1, suite.suiteId, senderEphemeral.publicKey, ciphertext)
            } finally {
                plaintext.fill(0)
                material.close()
            }
        } finally {
            senderEphemeral.close()
        }
    }

    /**
     * Кодът, който основното устройство показва след [authorize]; потребителят го сверява с [PendingLink.verificationCode]
     * на новото. Доказва, че новото устройство е приело точно този плик и тази идентичност. Не пази, ако потребителят е
     * подмамен да сканира ЧУЖДА заявка — затова приложението трябва ясно да пита „свързваш ли ново устройство?“.
     */
    public fun verificationCode(
        request: LinkingRequest,
        envelope: ProvisioningEnvelope,
        identity: IdentityPublicKeys,
    ): String = linkVerificationCode(suite, request, envelope, identity)
}
