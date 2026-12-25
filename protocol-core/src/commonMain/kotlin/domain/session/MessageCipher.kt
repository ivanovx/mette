package org.mette.protocol.domain.session

import org.mette.crypto.CryptoException
import org.mette.crypto.CryptoSuite
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SecretBytes
import org.mette.protocol.ProtocolEngine
import org.mette.protocol.ProtocolError
import org.mette.protocol.wire.AadBuilder
import org.mette.protocol.wire.PacketType
import org.mette.protocol.wire.WirePacket

/**
 * Симетричната част на едно съобщение: message seed -> (ключ, nonce) -> AEAD със каноничен AAD -> [WirePacket].
 * Не пази състояние; ratchet напредването и commit-ът са отговорност на извикващия (ProtocolEngine).
 */
public class MessageCipher(
    private val suite: CryptoSuite,
    private val kdf: RatchetKdf,
) {
    /** Консумира [message]: seed-ът се зануллява, защото е еднократен. */
    public fun seal(
        message: ChainMessage,
        ratchetKey: PublicKeyBytes,
        previousCounter: Long,
        plaintext: ByteArray,
        context: PairwiseContext,
        appContext: ByteArray = ByteArray(0),
        postQuantum: PostQuantumHeader = PostQuantumHeader.EMPTY,
    ): WirePacket {
        require(message.number in 0..WirePacket.MAX_COUNTER) { "message number out of range" }
        val version = kdf.protocolVersion
        val salt = if (version == ProtocolVersion.V3) suite.random.nextBytes(WirePacket.SALT_SIZE) else null
        val material = kdf.expandMessageKey(message.seed, salt)
        try {
            val header = WirePacket.encodeHeader(
                version, suite.suiteId, PacketType.MESSAGE, ratchetKey, previousCounter, message.number, salt, postQuantum,
            )
            val aad = AadBuilder.pairwise(version, suite.suiteId, header, context, appContext)
            val ciphertext = suite.aead.encrypt(material.aeadKey, material.nonce, plaintext, aad)
            return WirePacket.adopt(
                version, suite.suiteId, PacketType.MESSAGE, ratchetKey, previousCounter, message.number,
                salt, postQuantum, ciphertext,
            )
        } finally {
            material.close()
            message.seed.wipe()
        }
    }

    /**
     * Автентикира и дешифрира. [messageSeed] НЕ се зануллява (собственик е извикващият: той прави commit
     * само при успех). При грешка не се връща plaintext и нищо не е променено.
     */
    public fun open(
        messageSeed: SecretBytes,
        packet: WirePacket,
        context: PairwiseContext,
        appContext: ByteArray = ByteArray(0),
    ): ByteArray {
        if (packet.suiteId != suite.suiteId) throw ProtocolError.MalformedPacket()
        if (packet.version != kdf.protocolVersion) throw ProtocolError.AeadAuthenticationFailed()
        val aad = AadBuilder.pairwise(packet, context, appContext)
        val material = kdf.expandMessageKey(messageSeed, packet.saltBytes)
        try {
            return suite.aead.decrypt(material.aeadKey, material.nonce, packet.ciphertextBytes, aad)
        } catch (e: CryptoException.AeadAuthenticationFailed) {
            throw ProtocolError.AeadAuthenticationFailed(e)
        } finally {
            material.close()
        }
    }
}
