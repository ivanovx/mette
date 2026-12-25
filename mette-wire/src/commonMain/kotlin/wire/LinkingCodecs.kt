package org.mette.protocol.wire

import org.mette.crypto.AeadCipher
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.ProtocolError
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.account.LinkingRequest
import org.mette.protocol.domain.account.ProvisioningEnvelope

/** Строго парсване на недоверени заявки и пликове за свързване на устройство. */
public fun LinkingRequest.Companion.decode(bytes: ByteArray): LinkingRequest {
    if (bytes.size > LinkingRequest.ENCODED_SIZE) throw ProtocolError.MalformedPacket()
    val r = BinaryReader(bytes)
    val version = r.u8()
    if (version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(version)
    val suiteId = r.u8()
    if (suiteId == 0) throw ProtocolError.MalformedPacket()
    val key = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
    val deviceKeys = IdentityPublicKeys(PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE)), PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE)))
    val linkId = r.bytes(LinkingRequest.LINK_ID_SIZE)
    val createdAt = r.u64()
    r.requireFullyConsumed()
    return LinkingRequest(version, suiteId, key, deviceKeys, linkId, createdAt)
}

public fun ProvisioningEnvelope.Companion.decode(bytes: ByteArray): ProvisioningEnvelope {
    if (bytes.size > ProvisioningEnvelope.MAX_ENCODED_BYTES) throw ProtocolError.MalformedPacket()
    val r = BinaryReader(bytes)
    val version = r.u8()
    if (version != ProtocolVersion.V1) throw ProtocolError.UnsupportedVersion(version)
    val suiteId = r.u8()
    if (suiteId == 0) throw ProtocolError.MalformedPacket()
    val key = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
    val ciphertext = r.lengthPrefixed(ProvisioningEnvelope.MAX_ENCODED_BYTES)
    r.requireFullyConsumed()
    if (ciphertext.size < AeadCipher.TAG_SIZE) throw ProtocolError.MalformedPacket()
    return ProvisioningEnvelope(version, suiteId, key, ciphertext)
}
