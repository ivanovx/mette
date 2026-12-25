package org.mette.protocol.domain.account

import org.mette.crypto.Bytes
import org.mette.crypto.CryptoException
import org.mette.crypto.CryptoSuite
import org.mette.crypto.DomainContext
import org.mette.crypto.DomainPurposes
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SecretBytes
import org.mette.protocol.InternalMetteApi
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.codec.peerAddress
import org.mette.protocol.domain.session.MessageKeyMaterial
import org.mette.protocol.domain.session.deriveKeyMaterial
import org.mette.protocol.domain.trust.SafetyNumberGenerator

private const val PAYLOAD_VERSION = 2
private val PROVISION_MAGIC: ByteArray = "mette/provision".encodeToByteArray()

internal fun provisioningKeys(
    suite: CryptoSuite,
    shared: SecretBytes,
    linkId: ByteArray,
    newDeviceKey: PublicKeyBytes,
    senderKey: PublicKeyBytes,
): MessageKeyMaterial {
    val info = Bytes.concat(linkId, newDeviceKey.copyBytes(), senderKey.copyBytes())
    return suite.kdf.deriveKeyMaterial(shared, DomainContext(ProtocolVersion.V1, DomainPurposes.PROVISIONING, info))
}

internal fun provisioningAad(
    version: Int,
    suiteId: Int,
    linkId: ByteArray,
    newDeviceKey: PublicKeyBytes,
    senderKey: PublicKeyBytes,
): ByteArray {
    val w = BinaryWriter(128)
    w.bytes(PROVISION_MAGIC)
    w.u8(version)
    w.u8(suiteId)
    w.lengthPrefixed(linkId)
    w.bytes(newDeviceKey.copyBytes())
    w.bytes(senderKey.copyBytes())
    return w.toByteArray()
}

/** Кодът за сверяване: 30 цифри (~99 бита) върху заявката, плика и приетия ключ на акаунта. */
internal fun linkVerificationCode(
    suite: CryptoSuite,
    request: LinkingRequest,
    envelope: ProvisioningEnvelope,
    account: AccountPublicKey,
): String =
    SafetyNumberGenerator(suite.sha512)
        .linkingCode(Bytes.concat(request.encode(), envelope.encode()), account)
        .chunked(5).joinToString(" ")

/** payload = version u8 | address | accountSigningPriv[32] | accountSigningPub[32] */
internal fun encodePayload(address: PeerAddress, account: AccountKeyPair): ByteArray {
    val w = BinaryWriter(160)
    try {
        w.u8(PAYLOAD_VERSION)
        w.peerAddress(address)
        account.signing.privateKey.withBytes { w.bytes(it) }
        w.bytes(account.signing.publicKey.copyBytes())
        return w.toByteArray()
    } finally {
        w.wipe()
    }
}

internal fun decodePayload(bytes: ByteArray): Pair<PeerAddress, AccountKeyPair> {
    var signingPrivate: ByteArray? = null
    try {
        val r = BinaryReader(bytes)
        if (r.u8() != PAYLOAD_VERSION) throw ProtocolError.MalformedPacket()
        val address = r.peerAddress()
        val sp = r.bytes(PublicKeyBytes.SIZE).also { signingPrivate = it }
        val spub = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
        r.requireFullyConsumed()
        val account = AccountKeyPair(KeyPairBytes(SecretBytes.adopt(sp), spub))
        signingPrivate = null
        return Pair(address, account)
    } finally {
        signingPrivate?.fill(0)
    }
}

/**
 * Провайдър-агностична проверка, че публичните и частните ключове си съответстват.
 */
@InternalMetteApi
public fun IdentityKeyPair.verifyConsistency(suite: CryptoSuite) {
    val probe = suite.keyAgreement.generateKeyPair()
    try {
        val dhOk = suite.keyAgreement.agree(dh.privateKey, probe.publicKey).use { a ->
            suite.keyAgreement.agree(probe.privateKey, dh.publicKey).use { b -> a.constantTimeEquals(b) }
        }
        if (!dhOk) throw ProtocolError.ProvisioningFailed()

        val domain = DomainContext(ProtocolVersion.V1, DomainPurposes.IDENTITY_CHECK, byteArrayOf(suite.suiteId.toByte()))
        val challenge = suite.random.nextBytes(32)
        val signature = suite.signer.sign(signing.privateKey, challenge, domain)
        if (!suite.verifier.verify(signing.publicKey, challenge, signature, domain)) throw ProtocolError.ProvisioningFailed()
    } catch (e: CryptoException) {
        throw ProtocolError.ProvisioningFailed(e)
    } finally {
        probe.close()
    }
}

/** Провайдър-агностична проверка, че частният ключ на акаунта съответства на публичния. */
@InternalMetteApi
public fun AccountKeyPair.verifyConsistency(suite: CryptoSuite) {
    try {
        val domain = DomainContext(ProtocolVersion.V1, DomainPurposes.IDENTITY_CHECK, byteArrayOf(suite.suiteId.toByte()))
        val challenge = suite.random.nextBytes(32)
        val signature = suite.signer.sign(signing.privateKey, challenge, domain)
        if (!suite.verifier.verify(signing.publicKey, challenge, signature, domain)) throw ProtocolError.ProvisioningFailed()
    } catch (e: CryptoException) {
        throw ProtocolError.ProvisioningFailed(e)
    }
}
