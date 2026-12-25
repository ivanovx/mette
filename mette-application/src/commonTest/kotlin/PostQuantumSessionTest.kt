package org.mette.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.mette.crypto.CryptoSuite
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.keys.OneTimeMlKemPreKeyUpload
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.keys.PreKeyFactory
import org.mette.protocol.domain.session.PostQuantumHeader
import org.mette.protocol.domain.session.WirePacket
import org.mette.protocol.storage.AeadAtRestProtector
import org.mette.protocol.storage.InMemoryBlobStore
import org.mette.protocol.storage.PersistentIdentityKeyStore
import org.mette.protocol.storage.PersistentState
import org.mette.protocol.wire.InboundPacket
import org.mette.protocol.wire.decode
import org.mette.protocol.wire.encode

/** V3: резервен ML-KEM ключ, ML-KEM ratchet и сол в пакета. Върху шифрован сторидж, така че минава и през StateCodec. */
class PostQuantumSessionTest {
    private val now = 1_800_000_000_000L
    private val alice = PeerAddress("alice", 1)
    private val bob = PeerAddress("bob", 2)

    private inner class Node(
        val suite: CryptoSuite,
        val address: PeerAddress,
        val state: PersistentState,
        val ids: PersistentIdentityKeyStore,
        val engine: ProtocolEngine,
    ) {
        suspend fun publish(id: Int, postQuantum: Boolean = true): PreKeyBundle {
            val factory = PreKeyFactory(suite)
            val record = factory.generateSignedPreKey(ids.getLocalIdentity(), address, REGISTRATION, id, now, postQuantum)
            state.preKeys.storeSignedPreKey(record)
            return PreKeyBundle.decode(
                factory.buildBundle(address, REGISTRATION, ids.getLocalIdentity(), record).encode(),
            )
        }

        suspend fun oneTimeMlKem(id: Int): OneTimeMlKemPreKeyUpload {
            val factory = PreKeyFactory(suite)
            val record = factory.generateOneTimeMlKemPreKeys(id, 1).single()
            state.preKeys.storeOneTimeMlKemPreKeys(listOf(record))
            return factory.signOneTimeMlKemPreKey(ids.getLocalIdentity(), address, REGISTRATION, record)
        }

        suspend fun send(to: Node, text: String): ByteArray = engine.encrypt(to.address, text.encodeToByteArray())

        suspend fun read(from: Node, packet: ByteArray): String = engine.decrypt(from.address, packet).decodeToString()
    }

    private suspend fun node(address: PeerAddress, interval: Int = 10): Node {
        val suite = testCryptoSuite()
        val blobs = InMemoryBlobStore()
        val protector = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))
        val limits = ProtocolLimits(postQuantumRatchetInterval = interval)
        val state = PersistentState(blobs, protector, limits) { now }
        val ids = PersistentIdentityKeyStore.open(blobs, protector, address, REGISTRATION) { DeviceIdentity.newAccount(suite, address) }
        return Node(suite, address, state, ids, ProtocolEngine(suite, ids, state.preKeys, state.sessions, state.skippedKeys, { now }, state.unitOfWork, limits = limits))
    }

    private fun ratchetPacket(bytes: ByteArray): WirePacket =
        when (val inbound = InboundPacket.decode(bytes)) {
            is InboundPacket.Message -> inbound.packet
            is InboundPacket.PreKey -> inbound.message.inner
        }

    @Test
    fun lastResortKeyGivesAHybridHandshakeWithoutOneTimeKeys() = runTest {
        val a = node(alice)
        val b = node(bob)
        val bundle = b.publish(1)
        assertEquals(ProtocolVersion.V3, bundle.version)
        assertNotNull(bundle.lastResortMlKemPreKey)
        a.engine.establishSession(bob, bundle)

        val first = a.send(b, "hi")
        val message = (InboundPacket.decode(first) as InboundPacket.PreKey).message
        assertEquals(ProtocolVersion.V3, message.version)
        assertNull(message.oneTimeMlKemPreKeyId)
        assertNotNull(message.oneTimeMlKemCiphertext)
        assertEquals("hi", b.read(a, first))
        assertEquals("yo", a.read(b, b.send(a, "yo")))
    }

    @Test
    fun oneTimeMlKemKeyReplacesTheLastResortKeyAndIsConsumed() = runTest {
        val a = node(alice)
        val b = node(bob)
        val bundle = b.publish(1).withOneTimeMlKemPreKey(b.oneTimeMlKem(5))
        assertEquals(ProtocolVersion.V3, bundle.version)
        assertNull(bundle.lastResortMlKemPreKey)
        a.engine.establishSession(bob, PreKeyBundle.decode(bundle.encode()))
        val first = a.send(b, "hi")
        assertEquals(5, (InboundPacket.decode(first) as InboundPacket.PreKey).message.oneTimeMlKemPreKeyId)
        assertEquals("hi", b.read(a, first))
        assertEquals(0, b.state.preKeys.oneTimeMlKemPreKeyCount())
    }

    @Test
    fun theServerCannotDowngradeAVersionThreePreKey() = runTest {
        val a = node(alice)
        val b = node(bob)
        val bundle = b.publish(1)
        val stripped = PreKeyBundle(
            ProtocolVersion.V1, bundle.suiteId, bundle.address, bundle.registrationId, bundle.identitySigningKey,
            bundle.identityDhKey, bundle.certificate, bundle.signedPreKeyId, bundle.signedPreKey, bundle.signedPreKeyTimestampMillis,
            bundle.signedPreKeySignature,
        )
        assertFailsWith<ProtocolError.InvalidSignature> { a.engine.establishSession(bob, stripped) }
        val asVersionTwo = stripped.withOneTimeMlKemPreKey(b.oneTimeMlKem(5))
        assertEquals(ProtocolVersion.V2, asVersionTwo.version)
        assertFailsWith<ProtocolError.InvalidSignature> { a.engine.establishSession(bob, asVersionTwo) }
    }

    @Test
    fun aSubstitutedLastResortKeyIsRejected() = runTest {
        val a = node(alice)
        val b = node(bob)
        val one = b.publish(1)
        val two = b.publish(2)
        val mixed = PreKeyBundle(
            one.version, one.suiteId, one.address, one.registrationId, one.identitySigningKey, one.identityDhKey,
            one.certificate, one.signedPreKeyId, one.signedPreKey, one.signedPreKeyTimestampMillis, one.signedPreKeySignature,
            lastResortMlKemPreKey = two.lastResortMlKemPreKey,
            lastResortMlKemPreKeySignature = two.lastResortMlKemPreKeySignature,
        )
        assertFailsWith<ProtocolError.InvalidSignature> { a.engine.establishSession(bob, mixed) }
    }

    @Test
    fun classicalSignedPreKeysStillWork() = runTest {
        val a = node(alice)
        val b = node(bob)
        a.engine.establishSession(bob, b.publish(1, postQuantum = false))
        val first = a.send(b, "hi")
        assertEquals(ProtocolVersion.V1, ratchetPacket(first).version)
        assertEquals("hi", b.read(a, first))
        val reply = b.send(a, "yo")
        assertEquals(ProtocolVersion.V1, ratchetPacket(reply).version)
        assertEquals("yo", a.read(b, reply))

        // старата сесия се надгражда с нов handshake, щом bob публикува V3
        assertEquals(ProtocolVersion.V1, a.engine.sessionVersion(bob))
        a.engine.establishSession(bob, b.publish(2))
        assertEquals(ProtocolVersion.V3, a.engine.sessionVersion(bob))
        val late = b.send(a, "late") // изпратено по старата сесия, докато новата пътува
        assertEquals("upgraded", b.read(a, a.send(b, "upgraded")))
        assertEquals("late", a.read(b, late))
        assertEquals(ProtocolVersion.V3, b.engine.sessionVersion(alice))
    }

    @Test
    fun theMlKemRatchetAdvertisesEncapsulatesAndRepeats() = runTest {
        val a = node(alice, interval = 3)
        val b = node(bob, interval = 3)
        a.engine.establishSession(bob, b.publish(1))
        var advertised = 0
        var encapsulated = 0
        var expectCiphertext = false
        for (round in 0 until 24) {
            val (from, to) = if (round % 2 == 0) a to b else b to a
            // две съобщения във всяка верига, разменени по ред: и двете носят едни и същи ML-KEM полета
            val one = from.send(to, "one $round")
            val two = from.send(to, "two $round")
            val header = ratchetPacket(one).postQuantum
            assertEquals(header.publicKey, ratchetPacket(two).postQuantum.publicKey)
            assertTrue(header.ciphertext.contentEquals(ratchetPacket(two).postQuantum.ciphertext))
            assertEquals(expectCiphertext, header.ciphertext != null, "round $round")
            expectCiphertext = header.publicKey != null
            if (header.publicKey != null) advertised++
            if (header.ciphertext != null) encapsulated++
            assertEquals("two $round", to.read(from, two))
            assertEquals("one $round", to.read(from, one))
        }
        assertTrue(advertised >= 7, "advertised $advertised")
        assertTrue(encapsulated >= 6, "encapsulated $encapsulated")
        assertEquals(ratchetPacket(b.send(a, "x")).version, ProtocolVersion.V3)
    }

    @Test
    fun theResponderAdvertisesAKeyInItsFirstReply() = runTest {
        val a = node(alice)
        val b = node(bob)
        a.engine.establishSession(bob, b.publish(1))
        b.read(a, a.send(b, "hi"))
        val reply = b.send(a, "yo")
        assertNotNull(ratchetPacket(reply).postQuantum.publicKey)
        a.read(b, reply)
        assertNotNull(ratchetPacket(a.send(b, "back")).postQuantum.ciphertext)
    }

    @Test
    fun tamperedMlKemFieldsChangeNothing() = runTest {
        val a = node(alice)
        val b = node(bob)
        a.engine.establishSession(bob, b.publish(1))
        b.read(a, a.send(b, "hi"))
        a.read(b, b.send(a, "yo"))
        val good = a.send(b, "secret")
        val packet = WirePacket.decode(good)
        val saltAt = WirePacket.HEADER_SIZE
        val ciphertextAt = saltAt + WirePacket.SALT_SIZE + 1
        for (offset in listOf(saltAt, ciphertextAt, ciphertextAt + 1000)) {
            val bad = good.copyOf().also { it[offset] = (it[offset].toInt() xor 1).toByte() }
            assertFailsWith<ProtocolError.AeadAuthenticationFailed> { b.read(a, bad) }
        }
        // махнат шифротекст: очаква се такъв, затова се отхвърля веднага
        val withoutCiphertext = WirePacket.adopt(
            packet.version, packet.suiteId, packet.packetType, packet.ratchetKey, packet.previousCounter, packet.counter,
            packet.salt, PostQuantumHeader.EMPTY, packet.ciphertext,
        ).encode()
        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { b.read(a, withoutCiphertext) }
        assertEquals("secret", b.read(a, good))
        assertEquals("ok", a.read(b, b.send(a, "ok")))
    }

    @Test
    fun packetsOfTheOtherVersionAreRejectedByTheSession() = runTest {
        val a = node(alice)
        val b = node(bob)
        a.engine.establishSession(bob, b.publish(1))
        b.read(a, a.send(b, "hi"))
        a.read(b, b.send(a, "yo"))
        val packet = WirePacket.decode(a.send(b, "x"))
        val asVersionOne = WirePacket(
            ProtocolVersion.V1, packet.suiteId, packet.packetType, packet.ratchetKey,
            packet.previousCounter, packet.counter, packet.ciphertext,
        ).encode()
        assertFailsWith<ProtocolError.AeadAuthenticationFailed> { b.read(a, asVersionOne) }
    }

    @Test
    fun simultaneousInitiationConverges() = runTest {
        val a = node(alice, interval = 1)
        val b = node(bob, interval = 1)
        a.engine.establishSession(bob, b.publish(1))
        b.engine.establishSession(alice, a.publish(1))
        val fromA = a.send(b, "from a")
        val fromB = b.send(a, "from b")
        assertEquals("from a", b.read(a, fromA))
        assertEquals("from b", a.read(b, fromB))
        repeat(6) {
            assertEquals("a$it", b.read(a, a.send(b, "a$it")))
            assertEquals("b$it", a.read(b, b.send(a, "b$it")))
        }
    }

    @Test
    fun aFirstMessageWithoutOneTimeKeysIsAcceptedOnlyOnce() = runTest {
        val a = node(alice)
        val b = node(bob)
        a.engine.establishSession(bob, b.publish(1))
        val first = a.send(b, "pay 100")
        assertEquals("pay 100", b.read(a, first))
        b.engine.resetSession(alice)
        assertFailsWith<ProtocolError.ReplayDetected> { b.read(a, first) }
        assertFalse(b.engine.hasSession(alice)) // нищо не е записано

        // изтритият signed prekey отнася и записите, а повторението остава невъзможно
        assertTrue(b.state.preKeys.deleteSignedPreKey(1))
        assertFailsWith<ProtocolError.KeyExpiredOrRotated> { b.read(a, first) }

        a.engine.establishSession(bob, b.publish(2)) // нов handshake работи
        assertEquals("again", b.read(a, a.send(b, "again")))
    }

    private companion object {
        const val REGISTRATION = 7
    }

    /** Архивираната сесия не пази първия си плик (ML-KEM шифротекст), но продължава да чете и да бъде повишавана. */
    @Test
    fun anArchivedSessionDropsItsHandshakeEnvelopeAndStillWorks() = runTest {
        val a = node(alice)
        val b = node(bob)
        a.engine.establishSession(bob, b.publish(1))
        val first = a.send(b, "first")
        assertEquals("first", b.read(a, first))
        val reply = b.send(a, "reply") // в старата сесия, още недоставено

        a.engine.establishSession(bob, b.publish(2))
        val record = assertNotNull(a.state.sessions.load(bob))
        assertNotNull(record.current.pending)
        assertNull(record.previous.single().pending)
        record.close()

        assertEquals("reply", a.read(b, reply)) // повишава архивираната сесия
        val next = a.send(b, "next")
        assertTrue(InboundPacket.decode(next) is InboundPacket.Message)
        assertEquals("next", b.read(a, next))
    }
}
