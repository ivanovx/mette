package org.mette.protocol

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import org.mette.crypto.MlKem768PublicKey
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.account.DeviceCertificate
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.account.LinkingRequest
import org.mette.protocol.domain.account.ProvisioningEnvelope
import org.mette.protocol.domain.keys.OneTimeMlKemPreKeyUpload
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.session.PacketType
import org.mette.protocol.domain.session.PostQuantumHeader
import org.mette.protocol.domain.session.WirePacket
import org.mette.protocol.wire.InboundPacket
import org.mette.protocol.wire.PreKeyMessage
import org.mette.protocol.wire.decode
import org.mette.protocol.wire.encode

class DecoderFuzzTest {
    private fun key(value: Int) = PublicKeyBytes(ByteArray(PublicKeyBytes.SIZE) { value.toByte() })

    private fun fixtures(): List<ByteArray> {
        val ratchet = WirePacket(1, 1, PacketType.MESSAGE, key(1), 0, 0, ByteArray(16) { 2 })
        val signedPreKeyBundle = PreKeyBundle(
            version = ProtocolVersion.V1,
            suiteId = 1,
            address = PeerAddress("bob", 1),
            registrationId = 3,
            identitySigningKey = key(3),
            identityDhKey = key(4),
            certificate = DeviceCertificate(AccountPublicKey(key(20)), ByteArray(64) { 21 }),
            signedPreKeyId = 5,
            signedPreKey = key(6),
            signedPreKeyTimestampMillis = 1_700_000_000_000L,
            signedPreKeySignature = ByteArray(64) { 7 },
        )
        val pqBundle = PreKeyBundle(
            version = ProtocolVersion.V2,
            suiteId = 1,
            address = PeerAddress("bob", 1),
            registrationId = 3,
            identitySigningKey = key(3),
            identityDhKey = key(4),
            certificate = DeviceCertificate(AccountPublicKey(key(20)), ByteArray(64) { 21 }),
            signedPreKeyId = 5,
            signedPreKey = key(6),
            signedPreKeyTimestampMillis = 1_700_000_000_000L,
            signedPreKeySignature = ByteArray(64) { 7 },
            oneTimeMlKemPreKeyId = 8,
            oneTimeMlKemPreKey = MlKem768PublicKey(ByteArray(MlKem768PublicKey.PUBLIC_KEY_SIZE) { 9 }),
            oneTimeMlKemPreKeySignature = ByteArray(64) { 10 },
        )
        val preKeyMessage = PreKeyMessage(
            version = ProtocolVersion.V1,
            suiteId = 1,
            sender = PeerAddress("alice", 2),
            registrationId = 4,
            identitySigningKey = key(11),
            identityDhKey = key(12),
            certificate = DeviceCertificate(AccountPublicKey(key(20)), ByteArray(64) { 21 }),
            ephemeralKey = key(13),
            signedPreKeyId = 14,
            oneTimePreKeyId = null,
            signature = ByteArray(64) { 15 },
            inner = ratchet,
        )
        val pqPreKeyMessage = PreKeyMessage(
            version = ProtocolVersion.V2,
            suiteId = 1,
            sender = PeerAddress("alice", 2),
            registrationId = 4,
            identitySigningKey = key(11),
            identityDhKey = key(12),
            certificate = DeviceCertificate(AccountPublicKey(key(20)), ByteArray(64) { 21 }),
            ephemeralKey = key(13),
            signedPreKeyId = 14,
            oneTimePreKeyId = null,
            signature = ByteArray(64) { 15 },
            inner = ratchet,
            oneTimeMlKemPreKeyId = 16,
            oneTimeMlKemCiphertext = ByteArray(1088) { 17 },
        )
        return listOf(
            ratchet.encode(),
            signedPreKeyBundle.encode(),
            pqBundle.encode(),
            preKeyMessage.encode(),
            pqPreKeyMessage.encode(),
            LinkingRequest(1, 1, key(18), IdentityPublicKeys(key(22), key(23)), ByteArray(16) { 19 }, 1_700_000_000_000L).encode(),
            ProvisioningEnvelope(1, 1, key(20), ByteArray(32) { 21 }).encode(),
        ) + versionThreeWireFixtures()
    }

    @Test
    fun publicDecodersRejectMalformedInputsWithoutLeakingParserExceptions() {
        val random = Random(0x5EED)
        val inputs = ArrayList<ByteArray>()
        val fixtures = fixtures()
        inputs.addAll(fixtures)

        for (fixture in fixtures) {
            for (offset in fixture.indices step 13) {
                inputs += fixture.copyOf().also { it[offset] = (it[offset].toInt() xor (1 shl (offset and 7))).toByte() }
            }
            for (length in 0 until fixture.size step maxOf(1, fixture.size / 16)) {
                inputs += fixture.copyOf(length)
            }
            inputs += fixture + byteArrayOf(0)
        }

        repeat(1_000) {
            val bytes = ByteArray(random.nextInt(0, 2_049))
            random.nextBytes(bytes)
            inputs += bytes
        }

        for (bytes in inputs) {
            checkDecoder("WirePacket", bytes) { WirePacket.decode(it).encode() }
            checkDecoder("PreKeyBundle", bytes) { PreKeyBundle.decode(it).encode() }
            checkDecoder("PreKeyMessage", bytes) { PreKeyMessage.decode(it).encode() }
            checkDecoder("InboundPacket", bytes) {
                when (val packet = InboundPacket.decode(it)) {
                    is InboundPacket.Message -> packet.packet.encode()
                    is InboundPacket.PreKey -> packet.message.encode()
                }
            }
            checkDecoder("LinkingRequest", bytes) { LinkingRequest.decode(it).encode() }
            checkDecoder("ProvisioningEnvelope", bytes) { ProvisioningEnvelope.decode(it).encode() }
        }
    }

    private inline fun checkDecoder(
        decoder: String,
        input: ByteArray,
        decodeAndEncode: (ByteArray) -> ByteArray,
    ) {
        try {
            assertContentEquals(input, decodeAndEncode(input), "$decoder accepted non-canonical input")
        } catch (_: ProtocolError) {
            // Malformed and unsupported wire inputs must fail through the protocol error API.
        }
    }
}

/** V3 форматите: с и без еднократен ключ, с всички полета на [PostQuantumHeader]. */
internal fun versionThreeWireFixtures(): List<ByteArray> {
    fun key(value: Int) = PublicKeyBytes(ByteArray(PublicKeyBytes.SIZE) { value.toByte() })
    val kemKey = MlKem768PublicKey(ByteArray(MlKem768PublicKey.PUBLIC_KEY_SIZE) { 9 })
    fun packet(header: PostQuantumHeader) =
        WirePacket.adopt(3, 1, PacketType.MESSAGE, key(1), 0, 0, ByteArray(16) { 5 }, header, ByteArray(16) { 2 })
    val lastResort = PreKeyBundle(
        3, 1, PeerAddress("bob", 1), 3, key(3), key(4), DeviceCertificate(AccountPublicKey(key(20)), ByteArray(64) { 21 }),
        5, key(6), 1_700_000_000_000L, ByteArray(64) { 7 },
        lastResortMlKemPreKey = kemKey, lastResortMlKemPreKeySignature = ByteArray(64) { 10 },
    )
    fun message(id: Int?) = PreKeyMessage(
        3, 1, PeerAddress("alice", 2), 4, key(11), key(12), DeviceCertificate(AccountPublicKey(key(20)), ByteArray(64) { 21 }),
        key(13), 14, null, ByteArray(64) { 15 },
        packet(PostQuantumHeader.EMPTY), id, ByteArray(1088) { 17 },
    )
    return listOf(
        packet(PostQuantumHeader.EMPTY).encode(),
        packet(PostQuantumHeader(kemKey, null)).encode(),
        packet(PostQuantumHeader(kemKey, ByteArray(1088) { 3 })).encode(),
        lastResort.encode(),
        lastResort.withOneTimeMlKemPreKey(OneTimeMlKemPreKeyUpload(8, kemKey, ByteArray(64) { 11 })).encode(),
        message(null).encode(),
        message(16).encode(),
    )
}
