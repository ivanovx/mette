package org.mette.protocol.domain.account

import org.mette.crypto.CryptoException
import org.mette.crypto.CryptoSuite
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError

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
     * Определя на устройството, изпратило [request], адрес (`primary.userId`, [assignedDeviceId]) и удостоверява
     * ключовете му от заявката с ключа на акаунта [account]. Пликът съдържа само адреса и сертификата: ключът на акаунта
     * не напуска това устройство. Идентификаторът на устройството обикновено идва от сървъра.
     */
    public fun authorize(
        request: LinkingRequest,
        account: AccountKeyPair,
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
            try {
                suite.keyAgreement.agree(senderEphemeral.privateKey, request.deviceKeys.dhKey).wipe() // нискоредов ключ?
            } catch (e: CryptoException.InvalidPublicKey) {
                throw ProtocolError.ProvisioningFailed(e)
            }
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
            val device = PeerAddress(primary.userId, assignedDeviceId)
            val plaintext = encodePayload(device, DeviceCertificate.issue(suite, account, device, request.deviceKeys))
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
     * на новото. Доказва, че новото устройство е приело точно този плик и този ключ на акаунта, а основното е удостоверило
     * точно ключовете от тази заявка. Не пази, ако потребителят е
     * подмамен да сканира ЧУЖДА заявка — затова приложението трябва ясно да пита „свързваш ли ново устройство?“.
     */
    public fun verificationCode(
        request: LinkingRequest,
        envelope: ProvisioningEnvelope,
        account: AccountPublicKey,
    ): String = linkVerificationCode(suite, request, envelope, account)
}
