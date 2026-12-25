package org.mette.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.jvm.AeadKind
import org.mette.crypto.jvm.JvmCryptoSuite
import org.mette.protocol.application.devices.DeviceListReconciler
import org.mette.protocol.application.port.IdentityRepository
import org.mette.protocol.application.port.PreKeyRepository
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.account.DeviceInfo
import org.mette.protocol.domain.account.IdentityKeyPair
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.keys.PreKeyFactory
import org.mette.protocol.domain.session.WirePacket
import org.mette.protocol.domain.session.fairEvictions
import org.mette.protocol.domain.trust.BundlePolicy
import org.mette.protocol.domain.trust.IdentityChangePolicy
import org.mette.protocol.domain.trust.SafetyNumber
import org.mette.protocol.domain.trust.SafetyNumberGenerator
import org.mette.protocol.domain.trust.TrustDecision
import org.mette.protocol.storage.AeadAtRestProtector
import org.mette.protocol.storage.InMemoryBlobStore
import org.mette.protocol.storage.PersistentIdentityKeyStore
import org.mette.protocol.storage.PersistentState
import org.mette.protocol.storage.memory.InMemoryDeviceDirectory
import org.mette.protocol.storage.memory.InMemoryIdentityKeyStore
import org.mette.protocol.storage.memory.InMemoryPreKeyStore
import org.mette.protocol.storage.memory.InMemorySessionStore
import org.mette.protocol.storage.memory.InMemorySkippedKeyCache
import org.mette.protocol.wire.decode
import org.mette.protocol.wire.encode

class HardeningTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val now = 1_800_000_000_000L
    private val factory = PreKeyFactory(suite)

    private inner class Peer(val address: PeerAddress, policy: BundlePolicy) {
        val identity = DeviceIdentity.newAccount(suite, address)
        val preKeys = InMemoryPreKeyStore()
        val engine = ProtocolEngine(
            suite, InMemoryIdentityKeyStore(address, identity, 7), preKeys, InMemorySessionStore(),
            InMemorySkippedKeyCache(ProtocolLimits.DEFAULT), { now }, bundlePolicy = policy,
        )

        suspend fun bundle(id: Int, postQuantum: Boolean): PreKeyBundle {
            val signed = factory.generateSignedPreKey(identity, address, 7, id, now)
            preKeys.storeSignedPreKey(signed)
            val upload = if (!postQuantum) null else {
                val records = factory.generateOneTimeMlKemPreKeys(id, 1)
                preKeys.storeOneTimeMlKemPreKeys(records)
                factory.signOneTimeMlKemPreKey(identity, address, 7, records.single())
            }
            return factory.buildBundle(address, 7, identity, signed, null, upload)
        }
    }

    private val alice = PeerAddress("alice", 1)
    private val bob = PeerAddress("bob", 2)
    private val postQuantumOnly = BundlePolicy(requirePostQuantum = true)

    @Test
    fun requirePostQuantumRejectsClassicalBundlesAndMessages() = runTest {
        val strictAlice = Peer(alice, postQuantumOnly)
        val strictBob = Peer(bob, postQuantumOnly)
        assertFailsWith<ProtocolError.PostQuantumUnavailable> {
            strictAlice.engine.establishSession(bob, strictBob.bundle(1, postQuantum = false))
        }

        val lenientAlice = Peer(alice, BundlePolicy())
        lenientAlice.engine.establishSession(bob, strictBob.bundle(2, postQuantum = false))
        val classical = lenientAlice.engine.encrypt(bob, "hi".encodeToByteArray())
        assertFailsWith<ProtocolError.PostQuantumUnavailable> { strictBob.engine.decrypt(alice, classical) }
    }

    @Test
    fun requirePostQuantumAllowsHybridSessions() = runTest {
        val a = Peer(alice, postQuantumOnly)
        val b = Peer(bob, postQuantumOnly)
        a.engine.establishSession(bob, b.bundle(1, postQuantum = true))
        assertEquals("hi", b.engine.decrypt(alice, a.engine.encrypt(bob, "hi".encodeToByteArray())).decodeToString())
        assertEquals("yo", a.engine.decrypt(bob, b.engine.encrypt(alice, "yo".encodeToByteArray())).decodeToString())
    }

    @Test
    fun identitySafetyNumberCoversBothKeys() {
        val generator = SafetyNumberGenerator(suite.sha512)
        val local = IdentityKeyPair.generate(suite).publicKeys
        val remote = IdentityKeyPair.generate(suite).publicKeys
        val swappedSigning = IdentityPublicKeys(IdentityKeyPair.generate(suite).signing.publicKey, remote.dhKey)
        val swappedDh = IdentityPublicKeys(remote.signingKey, PublicKeyBytes(ByteArray(32) { 9 }))
        val a = "a".encodeToByteArray()
        val b = "b".encodeToByteArray()

        val base = generator.generateForIdentities(a, local, b, remote)
        assertEquals(SafetyNumber.LENGTH, base.digits.length)
        assertEquals(base, generator.generateForIdentities(b, remote, a, local))
        assertNotEquals(base, generator.generateForIdentities(a, local, b, swappedSigning))
        assertNotEquals(base, generator.generateForIdentities(a, local, b, swappedDh))
    }

    @Test
    fun writerWipesOutgrownBuffers() {
        val field = BinaryWriter::class.java.getDeclaredField("buffer").apply { isAccessible = true }
        val writer = BinaryWriter(16)
        writer.bytes(ByteArray(16) { 0x5A })
        val outgrown = field.get(writer) as ByteArray
        writer.u8(1)
        assertTrue(outgrown.all { it == 0.toByte() })
        assertEquals(17, writer.toByteArray().size)
    }

    // ---------------------------------------------------------------- регресии от одита

    private fun text(value: String) = value.encodeToByteArray()

    private suspend fun Peer.classicalBundle(id: Int): PreKeyBundle = bundle(id, postQuantum = false)

    @Test
    fun firstMessageReplayIsDetectedAfterResetAndAfterArchiveEviction() = runTest {
        val a = Peer(alice, BundlePolicy())
        val b = Peer(bob, BundlePolicy())
        a.engine.establishSession(bob, b.classicalBundle(1))
        val first = a.engine.encrypt(bob, text("pay 100"))
        b.engine.decrypt(alice, first)
        for (id in 2..8) { // избутва първата сесия от архива
            a.engine.establishSession(bob, b.classicalBundle(id))
            b.engine.decrypt(alice, a.engine.encrypt(bob, text("x")))
        }
        assertFailsWith<ProtocolError.ReplayDetected> { b.engine.decrypt(alice, first) }
        b.engine.resetSession(alice)
        assertFailsWith<ProtocolError.ReplayDetected> { b.engine.decrypt(alice, first) }
        b.preKeys.deleteSignedPreKey(1)
        assertFailsWith<ProtocolError.KeyExpiredOrRotated> { b.engine.decrypt(alice, first) }
    }

    @Test
    fun aRestoredSessionRowDoesNotRepeatKeyAndNonce() = runTest {
        val blobs = InMemoryBlobStore()
        val protector = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))
        val ids = PersistentIdentityKeyStore.open(blobs, protector, alice, 7) { DeviceIdentity.newAccount(suite, alice) }
        val state = PersistentState(blobs, protector) { now }
        val engine = ProtocolEngine(suite, ids, state.preKeys, state.sessions, state.skippedKeys, { now }, state.unitOfWork)
        val b = Peer(bob, BundlePolicy())
        val signed = factory.generateSignedPreKey(b.identity, bob, 7, 1, now, postQuantum = true)
        b.preKeys.storeSignedPreKey(signed)
        engine.establishSession(bob, factory.buildBundle(bob, 7, b.identity, signed))
        b.engine.decrypt(alice, engine.encrypt(bob, text("hi")))
        engine.decrypt(bob, b.engine.encrypt(alice, text("yo")))

        val row = blobs.transaction { tx -> tx.scan("sessions", "").single() }
        val one = WirePacket.decode(engine.encrypt(bob, text("attack at dawn")))
        blobs.transaction { tx -> tx.put("sessions", row.key, row.value) } // възстановено старо състояние
        val two = WirePacket.decode(engine.encrypt(bob, text("defend at dusk")))
        assertEquals(one.counter, two.counter)
        assertEquals(one.ratchetKey, two.ratchetKey)
        val xorOfCiphertexts = List(14) { one.ciphertext[it].toInt() xor two.ciphertext[it].toInt() }
        val xorOfPlaintexts = List(14) { text("attack at dawn")[it].toInt() xor text("defend at dusk")[it].toInt() }
        assertNotEquals(xorOfPlaintexts, xorOfCiphertexts)
        assertEquals("defend at dusk", b.engine.decrypt(alice, two.encode()).decodeToString())
    }

    private val lenient = BundlePolicy(identityChangePolicy = IdentityChangePolicy.ALLOW_WITH_FLAG)

    @Test
    fun anInboundIdentityChangeIsNeverSilent() = runTest {
        val b = Peer(bob, lenient)
        val real = Peer(alice, BundlePolicy())
        real.engine.establishSession(bob, b.classicalBundle(1))
        assertEquals(TrustDecision.FIRST_USE, b.engine.receive(alice, real.engine.encrypt(bob, text("real"))).newSessionTrust)
        assertEquals(null, b.engine.receive(alice, real.engine.encrypt(bob, text("more"))).newSessionTrust)

        val other = Peer(alice, BundlePolicy())
        other.engine.establishSession(bob, b.classicalBundle(2))
        val packet = other.engine.encrypt(bob, text("new phone"))
        assertFailsWith<ProtocolError.UntrustedIdentity> { b.engine.decrypt(alice, packet) }
        val received = b.engine.receive(alice, packet) // отказът не е консумирал нищо
        assertEquals("new phone", received.plaintext.decodeToString())
        assertEquals(TrustDecision.UNTRUSTED_CHANGED_KEY, received.newSessionTrust)
    }

    @Test
    fun receiveStillRejectsAChangedIdentityByDefault() = runTest {
        val b = Peer(bob, BundlePolicy())
        val real = Peer(alice, BundlePolicy())
        real.engine.establishSession(bob, b.classicalBundle(1))
        b.engine.decrypt(alice, real.engine.encrypt(bob, text("real")))
        val other = Peer(alice, BundlePolicy())
        other.engine.establishSession(bob, b.classicalBundle(2))
        val packet = other.engine.encrypt(bob, text("fake"))
        assertFailsWith<ProtocolError.UntrustedIdentity> { b.engine.receive(alice, packet) }
    }

    @Test
    fun aForeignIdentityIsNeverAcceptedForTheOwnAccount() = runTest {
        val ownOtherDevice = PeerAddress("bob", 9)
        val b = Peer(bob, lenient)
        val impostor = Peer(ownOtherDevice, lenient)
        // impostor е с друг акаунт, затова и той вижда bob като "свой акаунт с чужд ключ"
        assertFailsWith<ProtocolError.UntrustedIdentity> { impostor.engine.establishSession(bob, b.classicalBundle(1)) }
        assertFailsWith<ProtocolError.UntrustedIdentity> {
            b.engine.establishSession(ownOtherDevice, impostor.classicalBundle(1))
        }

        // и ако нападателят ползва променен клиент, входящата страна пак отказва
        val bundle = b.classicalBundle(2)
        val hostile = ProtocolEngine(
            suite,
            object : IdentityRepository by InMemoryIdentityKeyStore(ownOtherDevice, impostor.identity, 7) {
                override suspend fun evaluateTrust(userId: String, account: AccountPublicKey) = TrustDecision.TRUSTED
            },
            InMemoryPreKeyStore(), InMemorySessionStore(), InMemorySkippedKeyCache(ProtocolLimits.DEFAULT), { now },
        )
        hostile.establishSession(bob, bundle)
        val packet = hostile.encrypt(bob, text("self-sync"))
        assertFailsWith<ProtocolError.UntrustedIdentity> { b.engine.receive(ownOtherDevice, packet) }
    }

    @Test
    fun onePeerCannotEvictAnotherPeersSkippedKeys() = runTest {
        val limits = ProtocolLimits(maxSkippedMessagesPerChain = 20, maxCachedSkippedKeys = 20)
        val blobs = InMemoryBlobStore()
        val protector = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))
        val ids = PersistentIdentityKeyStore.open(blobs, protector, bob, 7) { DeviceIdentity.newAccount(suite, bob) }
        val state = PersistentState(blobs, protector, limits) { now }
        val persistent = ProtocolEngine(suite, ids, state.preKeys, state.sessions, state.skippedKeys, { now }, state.unitOfWork, limits = limits)
        val memoryKeys = InMemoryPreKeyStore()
        val memoryIdentity = DeviceIdentity.newAccount(suite, bob)
        val inMemory = ProtocolEngine(
            suite, InMemoryIdentityKeyStore(bob, memoryIdentity, 7), memoryKeys, InMemorySessionStore(),
            InMemorySkippedKeyCache(limits), { now }, limits = limits,
        )
        for ((engine, identity, keys) in listOf(
            Triple(persistent, ids.getLocalIdentity(), state.preKeys as PreKeyRepository),
            Triple(inMemory, memoryIdentity, memoryKeys as PreKeyRepository),
        )) {
            val signed = factory.generateSignedPreKey(identity, bob, 7, 1, now)
            keys.storeSignedPreKey(signed)
            val bundle = factory.buildBundle(bob, 7, identity, signed)
            val a = Peer(alice, BundlePolicy())
            val noisy = Peer(PeerAddress("mallory", 1), BundlePolicy())
            a.engine.establishSession(bob, bundle)
            noisy.engine.establishSession(bob, bundle)
            val late = a.engine.encrypt(bob, text("late"))
            engine.decrypt(alice, a.engine.encrypt(bob, text("on time")))
            repeat(20) { noisy.engine.encrypt(bob, text("drop")) }
            engine.decrypt(noisy.address, noisy.engine.encrypt(bob, text("flush")))
            assertEquals("late", engine.decrypt(alice, late).decodeToString())
        }
    }

    @Test
    fun fairEvictionLevelsTheLargestScopes() {
        val keys = listOf("a1", "b1", "a2", "c1", "a3", "a4", "b2", "a5")
        val scope = { key: String -> key.take(1) }
        assertEquals(emptyList(), fairEvictions(keys, 8, scope))
        assertEquals(listOf("a1", "a2"), fairEvictions(keys, 6, scope))
        assertEquals(listOf("a1", "b1", "a2", "a3", "a4"), fairEvictions(keys, 3, scope))
        assertEquals(6, fairEvictions(keys, 2, scope).size)
        assertEquals(listOf("a1"), fairEvictions(listOf("a1", "a2", "a3"), 2, scope))
    }

    @Test
    fun reconcilerDeletesThroughTheEngineOnly() = runTest {
        val directory = InMemoryDeviceDirectory()
        assertFailsWith<IllegalArgumentException> { DeviceListReconciler(directory, InMemorySessionStore()) }
        val a = Peer(alice, BundlePolicy())
        val b = Peer(bob, BundlePolicy())
        a.engine.establishSession(bob, b.classicalBundle(1))
        val reconciler = DeviceListReconciler(directory, a.engine)
        reconciler.reconcile("bob", listOf(DeviceInfo(2, 7)))
        assertTrue(a.engine.hasSession(bob))
        reconciler.reconcile("bob", listOf(DeviceInfo(3, 1)))
        assertEquals(false, a.engine.hasSession(bob))
    }
}
