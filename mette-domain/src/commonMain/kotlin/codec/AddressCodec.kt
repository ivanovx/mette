package org.mette.protocol.codec

import kotlin.text.CharacterCodingException
import org.mette.protocol.InternalMetteApi
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError

/** address = lp(userId utf8) || deviceId u32 */
@InternalMetteApi
public fun BinaryWriter.peerAddress(address: PeerAddress) {
    lengthPrefixed(address.userId.encodeToByteArray())
    u32(address.deviceId.toLong())
}

@InternalMetteApi
public fun BinaryReader.peerAddress(): PeerAddress {
    val raw = lengthPrefixed(PeerAddress.MAX_USER_ID_LENGTH * 4)
    val userId = try {
        // throwOnInvalidSequence: иначе невалиден UTF-8 тихо става U+FFFD и кодирането не е канонично.
        raw.decodeToString(throwOnInvalidSequence = true)
    } catch (e: CharacterCodingException) {
        throw ProtocolError.MalformedPacket(e)
    }
    val deviceId = u32()
    if (deviceId > Int.MAX_VALUE) throw ProtocolError.MalformedPacket()
    return try {
        PeerAddress(userId, deviceId.toInt())
    } catch (e: IllegalArgumentException) {
        throw ProtocolError.MalformedPacket(e)
    }
}
