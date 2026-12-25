package org.mette.protocol.wire

import org.mette.crypto.ProtocolVersion
import org.mette.protocol.ProtocolError
import org.mette.protocol.ProtocolLimits
import org.mette.protocol.domain.session.PacketType
import org.mette.protocol.domain.session.WirePacket

/** Диспечер по типа на пакета (байт 2): обикновено съобщение или съобщение с X3DH данни. */
public sealed class InboundPacket {
    public class Message(public val packet: WirePacket) : InboundPacket()

    public class PreKey(public val message: PreKeyMessage) : InboundPacket()

    public companion object {
        public fun decode(bytes: ByteArray, limits: ProtocolLimits = ProtocolLimits.DEFAULT): InboundPacket {
            if (bytes.size > limits.maxPacketBytes || bytes.size < 3) throw ProtocolError.MalformedPacket()
            val version = bytes[0].toInt() and 0xFF
            if (version !in ProtocolVersion.V1..ProtocolVersion.V3) throw ProtocolError.UnsupportedVersion(version)
            return when (bytes[2].toInt() and 0xFF) {
                PacketType.MESSAGE.code -> {
                    if (version == ProtocolVersion.V2) throw ProtocolError.UnsupportedVersion(version)
                    Message(WirePacket.decode(bytes, limits))
                }
                PacketType.PREKEY_MESSAGE.code -> PreKey(PreKeyMessage.decode(bytes, limits))
                else -> throw ProtocolError.MalformedPacket()
            }
        }
    }
}
