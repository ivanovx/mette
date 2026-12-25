package org.mette.protocol.storage

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.MlKem768Encapsulation
import org.mette.crypto.MlKem768KeyPair
import org.mette.crypto.MlKem768PublicKey
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SecretBytes
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.codec.peerAddress
import org.mette.protocol.domain.account.AccountKeyPair
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.account.DeviceCertificate
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.account.DeviceInfo
import org.mette.protocol.domain.account.IdentityKeyPair
import org.mette.protocol.domain.keys.LastResortMlKemPreKey
import org.mette.protocol.domain.keys.OneTimeMlKemPreKeyRecord
import org.mette.protocol.domain.keys.OneTimePreKeyRecord
import org.mette.protocol.domain.keys.SignedPreKeyRecord
import org.mette.protocol.domain.session.PendingPreKey
import org.mette.protocol.domain.session.PostQuantumHeader
import org.mette.protocol.domain.session.PostQuantumRatchet
import org.mette.protocol.domain.session.RatchetChain
import org.mette.protocol.domain.session.SessionRecord
import org.mette.protocol.domain.session.SessionState

class StateCodecTest {
    private fun bytes(b: Int, n: Int = 32) = ByteArray(n) { b.toByte() }
    private fun key(b: Int) = PublicKeyBytes(bytes(b))
    private fun secret(b: Int) = SecretBytes.adopt(bytes(b))

    private fun state(id: String, full: Boolean) = SessionState(
        sessionId = id,
        remote = PeerAddress("bob", 2),
        remoteRegistrationId = 22,
        localIdentityDhKey = key(1),
        remoteIdentityDhKey = key(2),
        baseKey = if (full) key(3) else null,
        rootKey = secret(4),
        dhSelf = KeyPairBytes(secret(5), key(6)),
        dhRemote = if (full) key(7) else null,
        sendChain = if (full) RatchetChain(secret(8), 3) else null,
        recvChain = if (full) RatchetChain(secret(9), 5) else null,
        previousSendChainLength = 11,
        pending = if (full) PendingPreKey(
            key(10), 4, 12, bytes(13, 64), 77, 14,
            bytes(15, MlKem768Encapsulation.CIPHERTEXT_SIZE),
        ) else null,
    )

    private fun postQuantumState(id: String): SessionState {
        val base = state(id, full = false)
        return SessionState(
            base.sessionId, base.remote, base.remoteRegistrationId, base.localIdentityDhKey, base.remoteIdentityDhKey,
            base.baseKey, base.rootKey, base.dhSelf, base.dhRemote, base.sendChain, base.recvChain, 1,
            // резервен ключ: шифротекст без id
            PendingPreKey(key(10), 4, null, bytes(13, 64), 77, null, bytes(15, MlKem768Encapsulation.CIPHERTEXT_SIZE), 3),
            PostQuantumRatchet(
                PostQuantumHeader(MlKem768PublicKey(bytes(16, 1184)), bytes(17, 1088)),
                MlKem768KeyPair(MlKem768PublicKey(bytes(18, 1184)), SecretBytes.copyOf(bytes(19, 2400))),
                MlKem768PublicKey(bytes(20, 1184)), 6,
            ),
        )
    }

    private fun record() = SessionRecord(state("aa11", full = true), listOf(state("bb22", full = false), state("cc33", full = true)))

    @Test
    fun postQuantumSessionRoundTripsAndRejectsTruncation() {
        val encoded = StateCodec.encodeSessionRecord(SessionRecord(postQuantumState("dd44")))
        val decoded = StateCodec.decodeSessionRecord(encoded).current
        assertContentEquals(encoded, StateCodec.encodeSessionRecord(SessionRecord(decoded)))
        assertEquals(3, decoded.version)
        assertEquals(3, decoded.pending?.handshakeVersion)
        assertNull(decoded.pending?.oneTimeMlKemPreKeyId)
        assertEquals(6, decoded.postQuantum?.chainsSinceKey)
        assertEquals(2400, decoded.postQuantum?.selfKey?.privateKey?.size)
        assertEquals(MlKem768PublicKey(bytes(20, 1184)), decoded.postQuantum?.remoteKey)
        for (len in 0 until encoded.size step 17) {
            assertFailsWith<ProtocolError.StorageError>("len=$len") { StateCodec.decodeSessionRecord(encoded.copyOf(len)) }
        }
    }

    @Test
    fun sessionRecordRoundTrips() {
        val encoded = StateCodec.encodeSessionRecord(record())
        val decoded = StateCodec.decodeSessionRecord(encoded)
        assertContentEquals(encoded, StateCodec.encodeSessionRecord(decoded))

        assertEquals(listOf("bb22", "cc33"), decoded.previous.map { it.sessionId })
        val current = decoded.current
        assertEquals(PeerAddress("bob", 2), current.remote)
        assertEquals(3L, current.sendChain?.counter)
        assertEquals(5L, current.recvChain?.counter)
        assertEquals(11L, current.previousSendChainLength)
        assertEquals(12, current.pending?.oneTimePreKeyId)
        assertEquals(14, current.pending?.oneTimeMlKemPreKeyId)
        assertContentEquals(
            bytes(15, MlKem768Encapsulation.CIPHERTEXT_SIZE),
            checkNotNull(current.pending?.oneTimeMlKemCiphertext),
        )
        assertEquals(key(7), current.dhRemote)
        assertTrue(current.rootKey.constantTimeEquals(secret(4)))
        assertNull(decoded.previous[0].baseKey)
        assertNull(decoded.previous[0].sendChain)
        assertNull(decoded.previous[0].pending)
    }

    @Test
    fun everyTruncationIsAStorageError() {
        val encoded = StateCodec.encodeSessionRecord(record())
        for (len in 0 until encoded.size) {
            assertFailsWith<ProtocolError.StorageError>("len=$len") { StateCodec.decodeSessionRecord(encoded.copyOf(len)) }
        }
    }

    @Test
    fun trailingBytesAndUnknownVersionAreRejected() {
        val encoded = StateCodec.encodeSessionRecord(record())
        assertFailsWith<ProtocolError.StorageError> { StateCodec.decodeSessionRecord(encoded + byteArrayOf(0)) }
        assertFailsWith<ProtocolError.StorageError> { StateCodec.decodeSessionRecord(encoded.copyOf().also { it[0] = 4 }) }
    }

    /** Записите на предишните издания: без handshakeVersion и без ML-KEM ratchet. */
    private fun legacySession(version: Int): ByteArray {
        val w = org.mette.protocol.codec.BinaryWriter()
        w.u8(version)
        w.lengthPrefixed("legacy".encodeToByteArray())
        w.peerAddress(PeerAddress("bob", 2))
        w.u32(22)
        w.bytes(bytes(1))
        w.bytes(bytes(2))
        w.u8(1)
        w.bytes(bytes(3))
        w.bytes(bytes(4))
        w.bytes(bytes(5))
        w.bytes(bytes(6))
        w.u8(0)
        w.u8(0)
        w.u8(0)
        w.u64(11)
        w.u8(1)
        w.bytes(bytes(10))
        w.u32(4)
        w.u8(1)
        w.u32(12)
        w.bytes(bytes(13, 64))
        w.u32(77)
        if (version == 2) {
            w.u8(1)
            w.u32(9)
            w.bytes(bytes(14, 1088))
        }
        w.u16(0)
        return w.toByteArray()
    }

    @Test
    fun versionOneSessionWithPendingPreKeyRemainsReadable() {
        val decoded = StateCodec.decodeSessionRecord(legacySession(1))
        assertEquals("legacy", decoded.current.sessionId)
        assertEquals(12, decoded.current.pending?.oneTimePreKeyId)
        assertNull(decoded.current.pending?.oneTimeMlKemPreKeyId)
        assertEquals(1, decoded.current.pending?.handshakeVersion)
        assertEquals(1, decoded.current.version)
    }

    @Test
    fun versionTwoSessionRemainsReadableAndKeepsItsProtocolVersion() {
        val decoded = StateCodec.decodeSessionRecord(legacySession(2))
        assertEquals(9, decoded.current.pending?.oneTimeMlKemPreKeyId)
        assertEquals(2, decoded.current.pending?.handshakeVersion)
        assertEquals(1, decoded.current.version)

        // презаписването надгражда формата на диска, не и протокола на сесията
        val rewritten = StateCodec.encodeSessionRecord(decoded)
        assertEquals(3, rewritten[0].toInt())
        val again = StateCodec.decodeSessionRecord(rewritten)
        assertEquals(2, again.current.pending?.handshakeVersion)
        assertContentEquals(bytes(14, 1088), again.current.pending?.oneTimeMlKemCiphertext)
        assertEquals(1, again.current.version)
    }

    @Test
    fun signedPreKeyWithLastResortKeyRoundTrips() {
        val mlKem = LastResortMlKemPreKey(
            MlKem768KeyPair(MlKem768PublicKey(bytes(5, 1184)), SecretBytes.copyOf(bytes(6, 2400))), bytes(7, 64),
        )
        val record = SignedPreKeyRecord(7, KeyPairBytes(secret(1), key(2)), 5L, bytes(3, 64), mlKem)
        val encoded = StateCodec.encodeSignedPreKey(record)
        assertEquals(2, encoded[0].toInt())
        val decoded = StateCodec.decodeSignedPreKey(encoded)
        assertContentEquals(bytes(5, 1184), decoded.lastResortMlKem?.keyPair?.publicKey?.copyBytes())
        assertContentEquals(bytes(7, 64), decoded.lastResortMlKem?.signature)
        assertContentEquals(encoded, StateCodec.encodeSignedPreKey(decoded))
        assertFailsWith<ProtocolError.StorageError> { StateCodec.decodeSignedPreKey(encoded.copyOf(encoded.size - 1)) }
    }

    @Test
    fun signedPreKeyGoldenEncoding() {
        val record = SignedPreKeyRecord(7, KeyPairBytes(secret(0x11), key(0x22)), 1_700_000_000_000L, bytes(0x33, 64))
        val expected = "01" + "00000007" + "11".repeat(32) + "22".repeat(32) + "0000018bcfe56800" + "33".repeat(64)
        assertEquals(expected, StateCodec.encodeSignedPreKey(record).toHexString())

        val decoded = StateCodec.decodeSignedPreKey(StateCodec.encodeSignedPreKey(record))
        assertEquals(7, decoded.id)
        assertEquals(1_700_000_000_000L, decoded.timestampMillis)
        assertTrue(decoded.keyPair.privateKey.constantTimeEquals(secret(0x11)))
        assertContentEquals(bytes(0x33, 64), decoded.signature)
    }

    @Test
    fun oneTimePreKeyIdentityAndDevicesRoundTrip() {
        val otp = OneTimePreKeyRecord(9, KeyPairBytes(secret(1), key(2)))
        val otpBytes = StateCodec.encodeOneTimePreKey(otp)
        assertContentEquals(otpBytes, StateCodec.encodeOneTimePreKey(StateCodec.decodeOneTimePreKey(otpBytes)))

        val pair = IdentityKeyPair(KeyPairBytes(secret(3), key(4)), KeyPairBytes(secret(5), key(6)))
        val pairBytes = StateCodec.encodeIdentityPair(pair)
        val decodedPair = StateCodec.decodeIdentityPair(pairBytes)
        assertEquals(pair.publicKeys, decodedPair.publicKeys)
        assertTrue(decodedPair.dh.privateKey.constantTimeEquals(secret(5)))

        val certificate = DeviceCertificate(AccountPublicKey(key(7)), bytes(0x44, 64))
        val local = StateCodec.encodeLocalIdentity(PeerAddress("alice", 1), 11, DeviceIdentity(pair, certificate))
        val decodedLocal = StateCodec.decodeLocalIdentity(local)
        assertEquals(PeerAddress("alice", 1), decodedLocal.address)
        assertEquals(11, decodedLocal.registrationId)
        assertEquals(pair.publicKeys, decodedLocal.identity.keys.publicKeys)
        assertEquals(certificate, decodedLocal.identity.certificate)
        assertNull(decodedLocal.identity.account)

        // одобрено устройство пази и частния ключ на акаунта
        val account = AccountKeyPair(KeyPairBytes(secret(8), key(7)))
        val approved = StateCodec.decodeLocalIdentity(
            StateCodec.encodeLocalIdentity(PeerAddress("alice", 1), 11, DeviceIdentity(pair, certificate, account)),
        )
        assertTrue(checkNotNull(approved.identity.account).signing.privateKey.constantTimeEquals(secret(8)))
        assertEquals(account.publicKey, approved.identity.accountKey)
        for (len in 0 until local.size) {
            assertFailsWith<ProtocolError.StorageError>("local len=$len") { StateCodec.decodeLocalIdentity(local.copyOf(len)) }
        }

        val remote = AccountPublicKey(key(7))
        assertEquals(remote, StateCodec.decodeRemoteIdentity(StateCodec.encodeRemoteIdentity(remote)))

        val devices = listOf(DeviceInfo(2, 22), DeviceInfo(3, 33))
        assertEquals(devices, StateCodec.decodeDevices(StateCodec.encodeDevices(devices)))
    }

    @Test
    fun oneTimeMlKemPreKeyRoundTripsWithTheFullPrivateKey() {
        val record = OneTimeMlKemPreKeyRecord(
            19,
            MlKem768KeyPair(
                MlKem768PublicKey(bytes(2, MlKem768PublicKey.PUBLIC_KEY_SIZE)),
                SecretBytes.adopt(bytes(1, MlKem768KeyPair.PRIVATE_KEY_SIZE)),
            ),
        )
        val encoded = StateCodec.encodeOneTimeMlKemPreKey(record)
        val decoded = StateCodec.decodeOneTimeMlKemPreKey(encoded)
        assertContentEquals(encoded, StateCodec.encodeOneTimeMlKemPreKey(decoded))
        assertEquals(record.id, decoded.id)
        assertTrue(record.keyPair.privateKey.constantTimeEquals(decoded.keyPair.privateKey))
    }

    @Test
    fun smallRecordsRejectTruncationAndTrailingBytes() {
        val encodedPair = StateCodec.encodeIdentityPair(IdentityKeyPair(KeyPairBytes(secret(3), key(4)), KeyPairBytes(secret(5), key(6))))
        for (len in 0 until encodedPair.size) {
            assertFailsWith<ProtocolError.StorageError>("len=$len") { StateCodec.decodeIdentityPair(encodedPair.copyOf(len)) }
        }
        assertFailsWith<ProtocolError.StorageError> { StateCodec.decodeIdentityPair(encodedPair + byteArrayOf(0)) }
        assertFailsWith<ProtocolError.StorageError> { StateCodec.decodeDevices(byteArrayOf(1, 0, 5)) }
    }
}
