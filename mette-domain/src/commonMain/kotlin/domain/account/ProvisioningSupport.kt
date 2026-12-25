package org.mette.protocol.domain.account

import org.mette.crypto.Bytes
import org.mette.crypto.CryptoSuite
import org.mette.crypto.DomainContext
import org.mette.crypto.DomainPurposes
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SecretBytes
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.codec.peerAddress
import org.mette.protocol.domain.session.MessageKeyMaterial
import org.mette.protocol.domain.session.deriveKeyMaterial
import org.mette.protocol.domain.trust.SafetyNumberGenerator

private const val PAYLOAD_VERSION = 3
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

/** payload = version u8 | address | accountKey[32] | certificateSignature[64]. Без частни ключове. */
internal fun encodePayload(address: PeerAddress, certificate: DeviceCertificate): ByteArray {
    val w = BinaryWriter(160)
    w.u8(PAYLOAD_VERSION)
    w.peerAddress(address)
    w.bytes(certificate.accountKey.key.copyBytes())
    w.bytes(certificate.signature)
    return w.toByteArray()
}

internal fun decodePayload(bytes: ByteArray): Pair<PeerAddress, DeviceCertificate> {
    val r = BinaryReader(bytes)
    if (r.u8() != PAYLOAD_VERSION) throw ProtocolError.MalformedPacket()
    val address = r.peerAddress()
    val accountKey = AccountPublicKey(PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE)))
    val signature = r.bytes(DeviceCertificate.SIGNATURE_SIZE)
    r.requireFullyConsumed()
    return Pair(address, DeviceCertificate(accountKey, signature))
}
