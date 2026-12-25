package org.mette.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.mette.crypto.MlKem768KeyPair
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.application.prekeys.PreKeyManager
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.keys.PreKeyFactory
import org.mette.protocol.domain.keys.PreKeyKind
import org.mette.protocol.domain.keys.PreKeyPolicy
import org.mette.protocol.domain.trust.PreKeyBundleVerifier
import org.mette.protocol.storage.AeadAtRestProtector
import org.mette.protocol.storage.CachingBlobStore
import org.mette.protocol.storage.FakeBlobBackend
import org.mette.protocol.storage.PersistentState
import org.mette.protocol.storage.memory.InMemoryIdentityKeyStore
import org.mette.protocol.storage.memory.InMemoryPreKeyStore
import org.mette.protocol.storage.memory.InMemorySessionStore
import org.mette.protocol.storage.memory.InMemorySkippedKeyCache
import org.mette.protocol.wire.decode
import org.mette.protocol.wire.encode

class PreKeyManagerTest {
    private val day = 24L * 60 * 60 * 1000
    private var clock = 1_800_000_000_000L

    private suspend fun fixture(): Triple<PreKeyManager, InMemoryPreKeyStore, PeerAddress> {
        val suite = testCryptoSuite()
        val address = PeerAddress("bob", 2)
        val identities = InMemoryIdentityKeyStore(address, DeviceIdentity.newAccount(suite, address), 22)
        val store = InMemoryPreKeyStore()
        return Triple(PreKeyManager(suite, identities, store) { clock }, store, address)
    }

    @Test
    fun theFirstRunCreatesASignedPreKeyAndAFullBatch() = runTest {
        val (manager, store, address) = fixture()
        val result = manager.maintain(serverOneTimePreKeyCount = 0)

        val bundle = PreKeyBundle.decode(assertNotNull(result.signedPreKeyBundle))
        assertEquals(address, bundle.address)
        assertEquals(1, bundle.signedPreKeyId)
        assertNull(bundle.oneTimePreKey)
        PreKeyBundleVerifier(testCryptoSuite()).verify(address, bundle, clock) // подписът и ключовете са валидни

        assertEquals(100, result.newOneTimePreKeys.size)
        assertEquals((1..100).toList(), result.newOneTimePreKeys.map { it.id })
        assertEquals(100, store.oneTimePreKeyCount())
        assertEquals(bundle.encode().toHexString(), manager.currentSignedPreKeyBundle()!!.toHexString())
    }

    @Test
    fun nothingHappensWhileEverythingIsFresh() = runTest {
        val (manager, _, _) = fixture()
        manager.maintain(0)
        manager.acknowledgePublishedOneTimePreKeys(classicalIds = (1..100).toSet())
        clock += day
        assertTrue(manager.maintain(serverOneTimePreKeyCount = 100).isEmpty)
        assertTrue(manager.maintain(serverOneTimePreKeyCount = 20).isEmpty) // на водния знак, не под него
    }

    @Test
    fun oneTimePreKeysAreReplenishedOnlyBelowTheWatermarkUpToTheTarget() = runTest {
        val (manager, store, _) = fixture()
        manager.maintain(0)
        manager.acknowledgePublishedOneTimePreKeys(classicalIds = (1..100).toSet())
        val result = manager.maintain(serverOneTimePreKeyCount = 19)
        assertEquals(81, result.newOneTimePreKeys.size) // 100 - 19
        assertEquals(101, result.newOneTimePreKeys.first().id)
        assertNull(result.signedPreKeyBundle)
        assertEquals(181, store.oneTimePreKeyCount())
    }

    @Test
    fun idsAreNeverReusedEvenAfterKeysAreConsumed() = runTest {
        val (manager, store, _) = fixture()
        manager.maintain(0)
        for (id in 1..100) store.consumeOneTimePreKey(id)
        manager.acknowledgePublishedOneTimePreKeys(classicalIds = (1..100).toSet())
        val result = manager.maintain(serverOneTimePreKeyCount = 0)
        assertEquals(101, result.newOneTimePreKeys.first().id)
        assertEquals(200, result.newOneTimePreKeys.last().id)
    }

    @Test
    fun theSignedPreKeyIsRotatedAndOldOnesAreKeptThenDeleted() = runTest {
        val (manager, store, _) = fixture()
        manager.maintain(100)
        clock += 6 * day
        assertNull(manager.maintain(100).signedPreKeyBundle) // още не е време

        clock += 2 * day // ден 8: ротация
        val rotated = manager.maintain(100)
        assertEquals(2, PreKeyBundle.decode(assertNotNull(rotated.signedPreKeyBundle)).signedPreKeyId)
        assertNotNull(store.loadSignedPreKey(1)) // старият още се пази за закъснели първи съобщения
        assertTrue(rotated.deletedSignedPreKeyIds.isEmpty())

        clock += 23 * day // ден 31: ключ 1 е над срока на задържане; ключ 2 е на 23 дни и се сменя с 3
        val later = manager.maintain(100)
        assertEquals(listOf(1), later.deletedSignedPreKeyIds)
        assertEquals(3, PreKeyBundle.decode(assertNotNull(later.signedPreKeyBundle)).signedPreKeyId)
        assertNull(store.loadSignedPreKey(1))
        assertNotNull(store.loadSignedPreKey(2))
        assertNotNull(store.loadSignedPreKey(3))
    }

    @Test
    fun theCurrentSignedPreKeyIsNeverDeleted() = runTest {
        val (manager, store, _) = fixture()
        manager.maintain(100)
        clock += 400 * day // всичко е много старо, но текущият (нов) остава
        val result = manager.maintain(100)
        assertEquals(listOf(1), result.deletedSignedPreKeyIds)
        assertEquals(listOf(2), store.listSignedPreKeys().map { it.id })
    }

    @Test
    fun invalidPoliciesAndArgumentsAreRejected() = runTest {
        assertFailsWith<IllegalArgumentException> { PreKeyPolicy(oneTimePreKeyLowWatermark = 50, oneTimePreKeyTarget = 50) }
        assertFailsWith<IllegalArgumentException> { PreKeyPolicy(signedPreKeyRotationMillis = 10, signedPreKeyRetentionMillis = 5) }
        assertFailsWith<IllegalArgumentException> { PreKeyPolicy(oneTimePreKeyTarget = PreKeyFactory.MAX_BATCH + 1) }
        val (manager, _, _) = fixture()
        assertFailsWith<IllegalArgumentException> { manager.maintain(-1) }
    }

    @Test
    fun whatTheManagerPublishesCanBeConsumedByTheEngine() = runTest {
        val suite = testCryptoSuite()
        val bobAddress = PeerAddress("bob", 2)
        val aliceAddress = PeerAddress("alice", 1)
        val bobStore = InMemoryIdentityKeyStore(bobAddress, DeviceIdentity.newAccount(suite, bobAddress), 22)
        val bobPreKeys = InMemoryPreKeyStore()
        val bobEngine = ProtocolEngine(suite, bobStore, bobPreKeys, InMemorySessionStore(), InMemorySkippedKeyCache(ProtocolLimits.DEFAULT), { clock })
        val aliceEngine = ProtocolEngine(
            suite, InMemoryIdentityKeyStore(aliceAddress, DeviceIdentity.newAccount(suite, aliceAddress), 11), InMemoryPreKeyStore(),
            InMemorySessionStore(), InMemorySkippedKeyCache(ProtocolLimits.DEFAULT), { clock },
        )

        val published = PreKeyManager(suite, bobStore, bobPreKeys) { clock }.maintain(0)
        // сървърът добавя един one-time prekey към съхранения bundle (както BundleAssembler)
        val stored = PreKeyBundle.decode(assertNotNull(published.signedPreKeyBundle))
        val otp = published.newOneTimePreKeys.first()
        val forAlice = stored.withOneTimePreKey(otp.id, PublicKeyBytes(otp.publicKey))

        aliceEngine.establishSession(bobAddress, forAlice)
        val first = aliceEngine.encrypt(bobAddress, "hello".encodeToByteArray())
        assertEquals("hello", bobEngine.decrypt(aliceAddress, first).decodeToString())
        assertEquals(99, bobPreKeys.oneTimePreKeyCount()) // консумираният ключ е точно един
    }

    @Test
    fun idsSurviveARestartOnPersistentStorage() = runTest {
        val suite = testCryptoSuite()
        val backend = FakeBlobBackend()
        val protector = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))

        val first = PersistentState(CachingBlobStore.open(backend), protector) { clock }.preKeys
        assertEquals(1, first.allocateIds(PreKeyKind.ONE_TIME, 10))
        assertEquals(1, first.allocateIds(PreKeyKind.SIGNED, 1))

        val second = PersistentState(CachingBlobStore.open(backend), protector) { clock }.preKeys // рестарт
        assertEquals(11, second.allocateIds(PreKeyKind.ONE_TIME, 5))
        assertEquals(2, second.allocateIds(PreKeyKind.SIGNED, 1))
        assertEquals(16, second.allocateIds(PreKeyKind.ONE_TIME, 1))
    }

    @Test
    fun pendingUploadRecordsSurviveRestartAndAcknowledgementKeepsPrivateKeys() = runTest {
        val suite = testCryptoSuite()
        val address = PeerAddress("bob", 2)
        val protector = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))
        val backend = FakeBlobBackend()
        val policy = PreKeyPolicy(oneTimePreKeyLowWatermark = 2, oneTimePreKeyTarget = 4)
        val firstStore = PersistentState(CachingBlobStore.open(backend), protector) { clock }.preKeys
        val firstManager = PreKeyManager(
            suite,
            InMemoryIdentityKeyStore(address, DeviceIdentity.newAccount(suite, address), 22),
            firstStore,
            policy,
        ) { clock }

        val first = firstManager.maintain(serverOneTimePreKeyCount = 0, serverOneTimeMlKemPreKeyCount = 0)
        assertEquals((1..4).toList(), first.newOneTimePreKeys.map { it.id })
        assertEquals((1..4).toList(), first.newOneTimeMlKemPreKeys.map { it.id })

        val restartedStore = PersistentState(CachingBlobStore.open(backend), protector) { clock }.preKeys
        val restartedManager = PreKeyManager(
            suite,
            InMemoryIdentityKeyStore(address, DeviceIdentity.newAccount(suite, address), 22),
            restartedStore,
            policy,
        ) { clock }
        val retried = restartedManager.maintain(serverOneTimePreKeyCount = 0, serverOneTimeMlKemPreKeyCount = 0)
        assertEquals(first.newOneTimePreKeys.map { it.id }, retried.newOneTimePreKeys.map { it.id })
        assertEquals(
            first.newOneTimePreKeys.map { it.publicKey.toHexString() },
            retried.newOneTimePreKeys.map { it.publicKey.toHexString() },
        )
        assertEquals(
            first.newOneTimeMlKemPreKeys.map { it.publicKey.copyBytes().toHexString() },
            retried.newOneTimeMlKemPreKeys.map { it.publicKey.copyBytes().toHexString() },
        )
        assertEquals(
            first.newOneTimeMlKemPreKeys.map { it.signature.toHexString() },
            retried.newOneTimeMlKemPreKeys.map { it.signature.toHexString() },
        )
        assertEquals(4, restartedStore.oneTimePreKeyCount())
        assertEquals(4, restartedStore.oneTimeMlKemPreKeyCount())

        restartedManager.acknowledgePublishedOneTimePreKeys(
            classicalIds = retried.newOneTimePreKeys.map { it.id }.toSet(),
            mlKemIds = retried.newOneTimeMlKemPreKeys.map { it.id }.toSet(),
        )
        assertTrue(restartedStore.listPendingOneTimePreKeyUploads().isEmpty())
        assertTrue(restartedStore.listPendingOneTimeMlKemPreKeyUploads().isEmpty())
        assertEquals(4, restartedStore.oneTimePreKeyCount())
        assertEquals(4, restartedStore.oneTimeMlKemPreKeyCount())
    }

    @Test
    fun managerCreatesSignedOneTimeMlKemUploadsForEveryBundleVersion() = runTest {
        oneTimeMlKemUploadsGiveBundlesOfVersion(2, postQuantumSignedPreKeys = false)
        oneTimeMlKemUploadsGiveBundlesOfVersion(3, postQuantumSignedPreKeys = true)
    }

    @Test
    fun aClassicalSignedPreKeyIsReplacedAtOnceWhenPostQuantumIsEnabled() = runTest {
        val suite = testCryptoSuite()
        val address = PeerAddress("bob", 2)
        val identities = InMemoryIdentityKeyStore(address, DeviceIdentity.newAccount(suite, address), 22)
        val store = InMemoryPreKeyStore()
        val before = PreKeyManager(suite, identities, store, PreKeyPolicy(postQuantumSignedPreKeys = false)) { clock }
        assertEquals(1, PreKeyBundle.decode(assertNotNull(before.maintain(100).signedPreKeyBundle)).version)

        val after = PreKeyManager(suite, identities, store) { clock } // същият момент: ротацията не чака интервала
        val rotated = PreKeyBundle.decode(assertNotNull(after.maintain(100).signedPreKeyBundle))
        assertEquals(3, rotated.version)
        assertEquals(2, rotated.signedPreKeyId)
        assertEquals(2, PreKeyBundle.decode(assertNotNull(after.currentSignedPreKeyBundle())).signedPreKeyId)
        assertNotNull(store.loadSignedPreKey(1)) // вече раздадените V1 bundles още работят
        assertTrue(after.maintain(100).signedPreKeyBundle == null)
    }

    private suspend fun oneTimeMlKemUploadsGiveBundlesOfVersion(version: Int, postQuantumSignedPreKeys: Boolean) {
        val suite = testCryptoSuite()
        val address = PeerAddress("bob", 2)
        val identity = DeviceIdentity.newAccount(suite, address)
        val identities = InMemoryIdentityKeyStore(address, identity, 22)
        val store = InMemoryPreKeyStore()
        val manager = PreKeyManager(
            suite, identities, store,
            PreKeyPolicy(
                oneTimePreKeyLowWatermark = 1, oneTimePreKeyTarget = 2, postQuantumSignedPreKeys = postQuantumSignedPreKeys,
            ),
        ) { clock }

        val maintenance = manager.maintain(
            serverOneTimePreKeyCount = 2,
            serverOneTimeMlKemPreKeyCount = 0,
        )
        assertEquals(2, maintenance.newOneTimeMlKemPreKeys.size)
        assertEquals(listOf(1, 2), maintenance.newOneTimeMlKemPreKeys.map { it.id })
        assertEquals(2, store.oneTimeMlKemPreKeyCount())

        val signed = assertNotNull(store.loadSignedPreKey(1))
        try {
            val bundle = PreKeyFactory(suite).buildBundle(
                address, 22, identity, signed,
                oneTimeMlKemPreKey = maintenance.newOneTimeMlKemPreKeys.first(),
            )
            assertEquals(version, bundle.version)
            PreKeyBundleVerifier(suite).verify(address, bundle, clock)
        } finally {
            signed.close()
        }
    }

    @Test
    fun oneTimeMlKemKeysAreEncryptedPersistedAndConsumedOnce() = runTest {
        val suite = testCryptoSuite()
        val backend = FakeBlobBackend()
        val protector = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))
        val generated = PreKeyFactory(suite).generateOneTimeMlKemPreKeys(4, 1).single()
        val generatedClassical = PreKeyFactory(suite).generateOneTimePreKeys(9, 1).single()
        try {
            val initial = PersistentState(CachingBlobStore.open(backend), protector) { clock }.preKeys
            initial.storeOneTimeMlKemPreKeys(listOf(generated))
            initial.storeOneTimePreKeys(listOf(generatedClassical))
        } finally {
            generated.close()
            generatedClassical.close()
        }

        val restarted = PersistentState(CachingBlobStore.open(backend), protector) { clock }.preKeys
        assertEquals(1, restarted.oneTimeMlKemPreKeyCount())
        assertEquals(1, restarted.oneTimePreKeyCount())
        val loaded = assertNotNull(restarted.loadOneTimeMlKemPreKey(4))
        try {
            assertEquals(4, loaded.id)
            assertEquals(MlKem768KeyPair.PRIVATE_KEY_SIZE, loaded.keyPair.privateKey.size)
        } finally {
            loaded.close()
        }
        assertFalse(restarted.consumeOneTimePreKeys(9, 99))
        assertEquals(1, restarted.oneTimePreKeyCount())
        assertEquals(1, restarted.oneTimeMlKemPreKeyCount())
        assertTrue(restarted.consumeOneTimePreKeys(9, 4))
        assertFalse(restarted.consumeOneTimePreKeys(9, 4))
        assertEquals(0, restarted.oneTimePreKeyCount())
        assertEquals(0, restarted.oneTimeMlKemPreKeyCount())
    }

    @Test
    fun signedPreKeysCanBeListedAndDeletedOnPersistentStorage() = runTest {
        val suite = testCryptoSuite()
        val address = PeerAddress("bob", 2)
        val identities = InMemoryIdentityKeyStore(address, DeviceIdentity.newAccount(suite, address), 22)
        val protector = AeadAtRestProtector(suite, AeadAtRestProtector.generateMasterKey(suite))
        val preKeys = PersistentState(CachingBlobStore.open(FakeBlobBackend()), protector) { clock }.preKeys
        val manager = PreKeyManager(suite, identities, preKeys) { clock }

        manager.maintain(100)
        clock += 8 * day
        manager.maintain(100)
        assertEquals(listOf(1, 2), preKeys.listSignedPreKeys().map { it.id })
        clock += 23 * day
        assertEquals(listOf(1), manager.maintain(100).deletedSignedPreKeyIds)
        assertEquals(listOf(2, 3), preKeys.listSignedPreKeys().map { it.id })
        assertNotNull(preKeys.loadSignedPreKey(3))
        assertNull(preKeys.loadSignedPreKey(1))
    }
}
