package org.mette.backend

import org.mette.protocol.ProtocolError
import org.mette.protocol.ProtocolLimits
import org.mette.protocol.wire.InboundPacket
import org.mette.protocol.wire.decode

/** Структурна проверка на пакет преди съхранение/препращане (отхвърля боклук и прекалено големи пакети). */
public object PacketInspector {
    
    @JvmStatic
    @JvmOverloads
    @Throws(ProtocolError::class)
    public fun inspect(
        packet: ByteArray, 
        maxPacketBytes: Int = ProtocolLimits.DEFAULT.maxPacketBytes): PacketInfo {
            
        val limits = ProtocolLimits(maxPacketBytes = maxPacketBytes)
        
        return when (val inbound = InboundPacket.decode(packet, limits)) {
            is InboundPacket.Message ->
                PacketInfo(
                    PacketKind.MESSAGE, 
                    inbound.packet.version, 
                    inbound.packet.suiteId, 
                    packet.size, 
                    null, 
                    null)
                        
            is InboundPacket.PreKey ->
                PacketInfo(
                    PacketKind.PREKEY_MESSAGE,
                    inbound.message.version,
                    inbound.message.suiteId,
                    packet.size,
                    inbound.message.sender.userId,
                    inbound.message.sender.deviceId)
        }
    }
}
