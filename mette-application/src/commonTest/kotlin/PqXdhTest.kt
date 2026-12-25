package org.mette.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlinx.coroutines.test.runTest
import org.mette.crypto.CryptoSuite
import org.mette.crypto.MlKem768Encapsulation
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.keys.PreKeyFactory
import org.mette.protocol.storage.memory.InMemoryIdentityKeyStore
import org.mette.protocol.storage.memory.InMemoryPreKeyStore
import org.mette.protocol.storage.memory.InMemorySessionStore
import org.mette.protocol.storage.memory.InMemorySkippedKeyCache
import org.mette.protocol.wire.InboundPacket
import org.mette.protocol.wire.PreKeyMessage
import org.mette.protocol.wire.decode
import org.mette.protocol.wire.encode

private class PqParty(
    suite: CryptoSuite,
    val address: PeerAddress,
    private val registrationId: Int,
    nowMillis: Long,
) {
    val identity = DeviceIdentity.newAccount(suite, address)
    private val identityStore = InMemoryIdentityKeyStore(address, identity, registrationId)
    val preKeys = InMemoryPreKeyStore()
    private val engine = ProtocolEngine(
        suite, identityStore, preKeys, InMemorySessionStore(), InMemorySkippedKeyCache(ProtocolLimits.DEFAULT),
        { nowMillis },
    )
    private val factory = PreKeyFactory(suite)

    suspend fun bundle(nowMillis: Long): PreKeyBundle {
        val signed = factory.generateSignedPreKey(identity, address, registrationId, 1, nowMillis)
        val oneTimeMlKem = factory.generateOneTimeMlKemPreKeys(1, 1).single()
        try {
            preKeys.storeSignedPreKey(signed)
            preKeys.storeOneTimeMlKemPreKeys(listOf(oneTimeMlKem))
            val upload = factory.signOneTimeMlKemPreKey(identity, address, registrationId, oneTimeMlKem)
            return factory.buildBundle(
                address, registrationId, identity, signed, oneTimeMlKemPreKey = upload,
            )
        } finally {
            signed.close()
            oneTimeMlKem.close()
        }
    }

    suspend fun establish(peer: PeerAddress, bundle: PreKeyBundle) {
        engine.establishSession(peer, bundle)
    }

    suspend fun encrypt(peer: PeerAddress, message: String): ByteArray =
        engine.encrypt(peer, message.encodeToByteArray())

    suspend fun decrypt(peer: PeerAddress, packet: ByteArray): String =
        engine.decrypt(peer, packet).decodeToString()
}

class PqXdhTest {
    private val now = 1_800_000_000_000L

    @Test
    fun pqHandshakeMixesMlKemAndConsumesItsOneTimePreKeyAfterAuthentication() = runTest {
        val suite = testCryptoSuite()
        val alice = PqParty(suite, PeerAddress("alice", 1), 11, now)
        val bob = PqParty(suite, PeerAddress("bob", 2), 22, now)
        val bundle = bob.bundle(now)
        assertEquals(ProtocolVersion.V2, bundle.version)

        alice.establish(bob.address, bundle)
        val first = alice.encrypt(bob.address, "post-quantum")
        val preKeyMessage = (InboundPacket.decode(first) as InboundPacket.PreKey).message
        assertEquals(ProtocolVersion.V2, preKeyMessage.version)
        assertEquals(ProtocolVersion.V1, preKeyMessage.inner.version)
        assertEquals(MlKem768Encapsulation.CIPHERTEXT_SIZE, preKeyMessage.oneTimeMlKemCiphertext?.size)
        assertEquals("post-quantum", bob.decrypt(alice.address, first))
        assertEquals(0, bob.preKeys.oneTimeMlKemPreKeyCount())

        assertEquals("reply", alice.decrypt(bob.address, bob.encrypt(alice.address, "reply")))
    }

    @Test
    fun tamperedPqHandshakeDoesNotConsumeTheOneTimeMlKemPreKey() = runTest {
        val suite = testCryptoSuite()
        val alice = PqParty(suite, PeerAddress("alice", 1), 11, now)
        val bob = PqParty(suite, PeerAddress("bob", 2), 22, now)
        alice.establish(bob.address, bob.bundle(now))
        val first = alice.encrypt(bob.address, "authenticated")
        val original = (InboundPacket.decode(first) as InboundPacket.PreKey).message
        val alteredCiphertext = checkNotNull(original.oneTimeMlKemCiphertext).also {
            it[0] = (it[0].toInt() xor 1).toByte()
        }
        val forged = PreKeyMessage(
            original.version, original.suiteId, original.sender, original.registrationId,
            original.identitySigningKey, original.identityDhKey, original.certificate, original.ephemeralKey,
            original.signedPreKeyId, original.oneTimePreKeyId, original.signature, original.inner,
            original.oneTimeMlKemPreKeyId, alteredCiphertext,
        ).encode()

        assertFailsWith<ProtocolError.InvalidSignature> { bob.decrypt(alice.address, forged) }
        assertEquals(1, bob.preKeys.oneTimeMlKemPreKeyCount())
        assertEquals("authenticated", bob.decrypt(alice.address, first))
        assertEquals(0, bob.preKeys.oneTimeMlKemPreKeyCount())
    }
}
