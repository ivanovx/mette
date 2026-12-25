package org.mette.protocol

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlinx.coroutines.test.runTest
import org.mette.crypto.CryptoSuite
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.keys.PreKeyFactory
import org.mette.protocol.storage.AeadAtRestProtector
import org.mette.protocol.storage.CachingBlobStore
import org.mette.protocol.storage.FakeBlobBackend
import org.mette.protocol.storage.PersistentIdentityKeyStore
import org.mette.protocol.storage.PersistentState
import org.mette.protocol.wire.InboundPacket
import org.mette.protocol.wire.decode

/**
 * Случайни разговори върху ненадеждна мрежа и устройства, които се сриват по време на запис. Всяко съобщение трябва да се
 * прочете вярно и НАЙ-МНОГО веднъж, а всичко, което мрежата не е загубила, накрая да може да се прочете. Сценарият
 * зависи само от seed-а в съобщението за грешка (ключовете са случайни, но не влияят на избора на стъпки).
 */
class RandomizedConversationTest {
    private val now = 1_800_000_000_000L
    private val limits = ProtocolLimits(maxArchivedSessions = 50)

    private inner class Device(private val suite: CryptoSuite, val address: PeerAddress, interval: Int) {
        private val protector = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))
        private val limits = this@RandomizedConversationTest.limits.copy(postQuantumRatchetInterval = interval)
        val backend = FakeBlobBackend()
        private var nextPreKeyId = 1
        private lateinit var ids: PersistentIdentityKeyStore
        private lateinit var state: PersistentState
        lateinit var engine: ProtocolEngine

        /** Рестарт: остава само записаното в backend-а. */
        suspend fun open() {
            val blobs = CachingBlobStore.open(backend)
            ids = PersistentIdentityKeyStore.open(blobs, protector, address, 7) { DeviceIdentity.newAccount(suite, address) }
            state = PersistentState(blobs, protector, limits) { now }
            engine = ProtocolEngine(suite, ids, state.preKeys, state.sessions, state.skippedKeys, { now }, state.unitOfWork, limits = limits)
        }

        suspend fun publish(postQuantum: Boolean, oneTime: Boolean): PreKeyBundle {
            val id = nextPreKeyId++
            val factory = PreKeyFactory(suite)
            val identity = ids.getLocalIdentity()
            val signed = factory.generateSignedPreKey(identity, address, 7, id, now, postQuantum)
            state.preKeys.storeSignedPreKey(signed)
            val bundle = factory.buildBundle(address, 7, identity, signed)
            if (!oneTime) return bundle
            val record = factory.generateOneTimePreKeys(id, 1).single()
            state.preKeys.storeOneTimePreKeys(listOf(record))
            return bundle.withOneTimePreKey(id, record.keyPair.publicKey)
        }

        /**
         * Изпълнява [operation]; при [crash] записът се проваля преди или след като е минал. След успял запис кешът в
         * паметта е остарял и рестартът е задължителен; след провален приложението може и да продължи без рестарт.
         */
        suspend fun survives(random: Random, crash: Boolean, operation: suspend () -> Unit): Crash {
            val after = random.nextBoolean()
            if (crash) {
                if (after) backend.crashAfterNextCommit = true else backend.failNextCommit = true
            }
            return try {
                operation()
                Crash.NONE
            } catch (e: IllegalStateException) {
                if (!crash) throw e
                if (after || random.nextBoolean()) open()
                if (after) Crash.AFTER_COMMIT else Crash.BEFORE_COMMIT
            } finally {
                backend.failNextCommit = false
                backend.crashAfterNextCommit = false
            }
        }
    }

    private enum class Crash { NONE, BEFORE_COMMIT, AFTER_COMMIT }

    private class Envelope(val id: Int, val from: Device, val to: Device, val packet: ByteArray) {
        val text get() = "message $id"
    }

    private suspend fun pair(suite: CryptoSuite, random: Random): List<Device> =
        listOf("alice", "bob").map { name ->
            Device(suite, PeerAddress(name, 1), interval = random.nextInt(1, 5)).also { it.open() }
        }

    private suspend fun handshake(random: Random, from: Device, to: Device) {
        from.engine.establishSession(
            to.address, to.publish(postQuantum = random.nextInt(4) != 0, oneTime = random.nextBoolean()),
        )
    }

    private suspend fun scenario(seeds: IntRange, run: suspend (CryptoSuite, Random) -> Unit) {
        val suite = testCryptoSuite()
        for (seed in seeds) {
            try {
                run(suite, Random(seed))
            } catch (e: Throwable) {
                throw AssertionError("seed=$seed: $e", e)
            }
        }
    }

    @Test
    fun everyMessageIsReadCorrectlyAndAtMostOnce() = runTest(timeout = 5.minutes) {
        scenario(1..6) { suite, random ->
            val devices = pair(suite, random)
            handshake(random, devices[0], devices[1])
            handshake(random, devices[1], devices[0]) // и двамата започват едновременно

            val inFlight = ArrayList<Envelope>()
            val done = ArrayList<Envelope>() // прочетени или загубени при срив след запис: втори път не бива да минат
            var nextId = 0
            var read = 0

            suspend fun deliver(index: Int, crash: Boolean) {
                val envelope = inFlight[index]
                val result = envelope.to.survives(random, crash) {
                    assertEquals(envelope.text, envelope.to.engine.decrypt(envelope.from.address, envelope.packet).decodeToString())
                }
                if (result == Crash.BEFORE_COMMIT) return // нищо не е записано: съобщението остава четимо
                if (result == Crash.NONE) read++
                done += inFlight.removeAt(index)
            }

            repeat(220) {
                val from = devices.random(random)
                val to = devices.first { it !== from }
                when (random.nextInt(100)) {
                    in 0 until 45 -> {
                        val id = nextId++
                        lateinit var packet: ByteArray
                        val result = from.survives(random, crash = random.nextInt(10) == 0) {
                            packet = from.engine.encrypt(to.address, "message $id".encodeToByteArray())
                        }
                        if (result == Crash.NONE) inFlight += Envelope(id, from, to, packet)
                    }
                    in 45 until 82 -> if (inFlight.isNotEmpty()) {
                        deliver(random.nextInt(inFlight.size), crash = random.nextInt(8) == 0)
                    }
                    in 82 until 85 -> if (inFlight.isNotEmpty()) inFlight.removeAt(random.nextInt(inFlight.size)) // изгубено
                    in 85 until 91 -> if (done.isNotEmpty()) {
                        val old = done.random(random)
                        assertFailsWith<ProtocolError> { old.to.engine.decrypt(old.from.address, old.packet) }
                    }
                    in 91 until 96 -> if (inFlight.isNotEmpty()) {
                        val index = random.nextInt(inFlight.size)
                        val target = inFlight[index]
                        val damaged = target.packet.copyOf()
                        val at = random.nextInt(damaged.size)
                        damaged[at] = (damaged[at].toInt() xor (1 shl random.nextInt(8))).toByte()
                        try {
                            val plaintext = target.to.engine.decrypt(target.from.address, damaged)
                            // външният плик на PreKeyMessage не се ползва, щом сесията вече съществува; вътрешното
                            // съобщение е автентично и е консумирано
                            assertTrue(InboundPacket.decode(target.packet) is InboundPacket.PreKey)
                            assertEquals(target.text, plaintext.decodeToString())
                            read++
                            done += inFlight.removeAt(index)
                        } catch (_: ProtocolError) {
                            // отхвърлено; оригиналът трябва да остане четим (проверява се при доставката му)
                        }
                    }
                    in 96 until 98 -> from.open()
                    else -> handshake(random, from, to)
                }
            }
            while (inFlight.isNotEmpty()) deliver(random.nextInt(inFlight.size), crash = false)
            for (old in done) {
                assertFailsWith<ProtocolError>("replay of ${old.text}") { old.to.engine.decrypt(old.from.address, old.packet) }
            }
            assertTrue(read > 40, "scenario is too short: $read")

            // и след всичко това разговорът продължава в двете посоки
            for ((from, to) in listOf(devices[0] to devices[1], devices[1] to devices[0])) {
                val packet = from.engine.encrypt(to.address, "still here".encodeToByteArray())
                assertEquals("still here", to.engine.decrypt(from.address, packet).decodeToString())
            }
        }
    }

    @Test
    fun durableDeliveryIsExactlyOnceAcrossCrashes() = runTest(timeout = 5.minutes) {
        scenario(101..106) { suite, random ->
            val devices = pair(suite, random)
            handshake(random, devices[0], devices[1])
            handshake(random, devices[1], devices[0])
            val inFlight = ArrayList<Envelope>()

            suspend fun retry(device: Device, operation: suspend () -> ByteArray): ByteArray {
                while (true) {
                    lateinit var result: ByteArray
                    if (device.survives(random, crash = random.nextInt(3) == 0) { result = operation() } == Crash.NONE) return result
                }
            }

            repeat(60) { id ->
                val from = devices.random(random)
                val to = devices.first { it !== from }
                val text = "message $id".encodeToByteArray()
                val packet = retry(from) { from.engine.encryptForOutbox(to.address, "id-$id", text) }
                assertContentEquals(packet, from.engine.encryptForOutbox(to.address, "id-$id", text)) // без нов шифротекст
                inFlight += Envelope(id, from, to, packet)

                while (inFlight.size > 6) {
                    val envelope = inFlight.removeAt(random.nextInt(inFlight.size))
                    val open = suspend {
                        envelope.to.engine.decryptToInbox(envelope.from.address, "id-${envelope.id}", envelope.packet)
                    }
                    repeat(random.nextInt(1, 4)) { // мрежата може да го достави няколко пъти
                        assertEquals(envelope.text, retry(envelope.to, open).decodeToString())
                    }
                    envelope.to.engine.acknowledgeIncoming(envelope.from.address, "id-${envelope.id}")
                    assertFailsWith<ProtocolError.DeliveryAlreadyAcknowledged> { open() }
                }
            }
        }
    }
}
