package org.mette.protocol.wire

import org.mette.crypto.AeadCipher
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.InternalMetteApi
import org.mette.protocol.ProtocolError
import org.mette.protocol.ProtocolLimits
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.domain.session.PacketType
import org.mette.protocol.domain.session.PostQuantumHeader
import org.mette.protocol.domain.session.WirePacket

/** Байтовият формат на [WirePacket] (описан там): сериализация и строго парсване на недоверени байтове. */
public fun WirePacket.encode(): ByteArray {
    val w = BinaryWriter(encodedSize)
    writeTo(w)
    return w.toByteArray()
}

@InternalMetteApi
public fun WirePacket.writeTo(w: BinaryWriter) {
    w.bytes(headerBytes())
    w.lengthPrefixed(ciphertextBytes)
}

    /**
     * Строго парсване на недоверени байтове. Размерът се проверява преди всичко останало;
     * непозната версия се докладва отделно ([ProtocolError.UnsupportedVersion]); всичко друго е
     * [ProtocolError.MalformedPacket]. suiteId се сверява с конфигурирания suite от извикващия.
     */
    public fun WirePacket.Companion.decode(bytes: ByteArray, limits: ProtocolLimits = ProtocolLimits.DEFAULT): WirePacket {
        if (bytes.size > limits.maxPacketBytes) throw ProtocolError.MalformedPacket()
        val r = BinaryReader(bytes)
        val version = r.u8()
        if (version != ProtocolVersion.V1 && version != ProtocolVersion.V3) throw ProtocolError.UnsupportedVersion(version)
        val suiteId = r.u8()
        if (suiteId == 0) throw ProtocolError.MalformedPacket()
        val type = PacketType.fromCode(r.u8()) ?: throw ProtocolError.MalformedPacket()
        if (type != PacketType.MESSAGE) throw ProtocolError.MalformedPacket()
        val ratchetKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
        val previousCounter = r.u32()
        val counter = r.u32()
        val salt = if (version == ProtocolVersion.V3) r.bytes(WirePacket.SALT_SIZE) else null
        val postQuantum = if (version == ProtocolVersion.V3) PostQuantumHeader.read(r) else PostQuantumHeader.EMPTY
        val ciphertext = r.lengthPrefixed(limits.maxPacketBytes)
        r.requireFullyConsumed()
        if (ciphertext.size < AeadCipher.TAG_SIZE) throw ProtocolError.MalformedPacket()
        return WirePacket.adopt(version, suiteId, type, ratchetKey, previousCounter, counter, salt, postQuantum, ciphertext)
    }
