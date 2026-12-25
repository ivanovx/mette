package org.mette.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest
import org.mette.crypto.DomainContext
import org.mette.crypto.DomainPurposes
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.jvm.AeadKind
import org.mette.crypto.jvm.JvmCryptoSuite
import org.mette.protocol.application.PreKeyBundleValidator
import org.mette.protocol.domain.account.AccountKeyPair
import org.mette.protocol.domain.account.DeviceCertificate
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.account.IdentityKeyPair
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.keys.PreKeyFactory
import org.mette.protocol.domain.trust.BundlePolicy
import org.mette.protocol.domain.trust.IdentityChangePolicy
import org.mette.protocol.domain.trust.TrustDecision
import org.mette.protocol.storage.memory.InMemoryIdentityKeyStore
import org.mette.protocol.storage.memory.InMemoryPreKeyStore
import org.mette.protocol.wire.decode
import org.mette.protocol.wire.encode

class PreKeyBundleValidatorTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val factory = PreKeyFactory(suite)
    private val now = 1_800_000_000_000L

    // Боб е един потребител с ЕДИН акаунт и две устройства, всяко със собствен ключ.
    private val bobAccount = AccountKeyPair.generate(suite)
    private val bobAddr = PeerAddress("bob", 2)
    private val bobPhone = PeerAddress("bob", 3)
    private val bobIdentity = DeviceIdentity.create(suite, bobAddr, bobAccount)
    private val bobPhoneIdentity = DeviceIdentity.create(suite, bobPhone, bobAccount)
    private val bobReg = 4242

    // Алиса също има акаунт, общ за устройствата ѝ; това е устройство 1.
    private val aliceAccount = AccountKeyPair.generate(suite)
    private val aliceIdentity = DeviceIdentity.create(suite, PeerAddress("alice", 1), aliceAccount)
    private val aliceStore = InMemoryIdentityKeyStore(PeerAddress("alice", 1), aliceIdentity, 1)
    private val validator = PreKeyBundleValidator(suite, aliceStore)

    private fun bundleFor(
        identity: DeviceIdentity,
        address: PeerAddress,
        reg: Int = bobReg,
        ts: Long = now,
        withOtp: Boolean = true,
    ): PreKeyBundle {
        val spk = factory.generateSignedPreKey(identity, address, reg, 7, ts)
        val otp = if (withOtp) factory.generateOneTimePreKeys(100, 1).single() else null
        return factory.buildBundle(address, reg, identity, spk, otp)
    }

    private fun bobBundle(ts: Long = now, withOtp: Boolean = true) = bundleFor(bobIdentity, bobAddr, ts = ts, withOtp = withOtp)

    private fun accountOf(b: PreKeyBundle) = b.certificate.accountKey

    private fun deviceKeysOf(b: PreKeyBundle) = IdentityPublicKeys(b.identitySigningKey, b.identityDhKey)

    /** Нов bundle със заменени полета и СЪЩИЯ подпис — за тест на tamper-detection. */
    private fun PreKeyBundle.with(
        suiteId: Int = this.suiteId,
        address: PeerAddress = this.address,
        registrationId: Int = this.registrationId,
        identitySigningKey: PublicKeyBytes = this.identitySigningKey,
        identityDhKey: PublicKeyBytes = this.identityDhKey,
        certificate: DeviceCertificate = this.certificate,
        signedPreKeyId: Int = this.signedPreKeyId,
        signedPreKey: PublicKeyBytes = this.signedPreKey,
        timestamp: Long = this.signedPreKeyTimestampMillis,
        signature: ByteArray = this.signedPreKeySignature,
        oneTimePreKey: PublicKeyBytes? = this.oneTimePreKey,
    ) = PreKeyBundle(
        version, suiteId, address, registrationId, identitySigningKey, identityDhKey, certificate,
        signedPreKeyId, signedPreKey, timestamp, signature,
        if (oneTimePreKey == null) null else (oneTimePreKeyId ?: 0), oneTimePreKey,
    )

    private fun freshDh() = suite.keyAgreement.generateKeyPair().publicKey

    @Test
    fun validBundleIsAcceptedAsFirstUseThenTrusted() = runTest {
        val bundle = bobBundle()
        val decoded = PreKeyBundle.decode(bundle.encode()) // и през wire кодирането
        assertEquals(TrustDecision.FIRST_USE, validator.validate(bobAddr, decoded, now).trust)

        aliceStore.recordIdentity(bobAddr.userId, accountOf(bundle))
        assertEquals(TrustDecision.TRUSTED, validator.validate(bobAddr, decoded, now).trust)
    }

    // ---- multi-device: доверието е по потребител ----

    @Test
    fun secondDeviceOfTrustedUserIsTrustedWithoutNewTofu() = runTest {
        val first = bobBundle()
        assertEquals(TrustDecision.FIRST_USE, validator.validate(bobAddr, first, now).trust)
        aliceStore.recordIdentity(bobAddr.userId, accountOf(first))

        // друго устройство на Боб: собствени ключове, prekeys и registrationId, СЪЩИЯТ акаунт
        val phone = bundleFor(bobPhoneIdentity, bobPhone, reg = 9001)
        assertNotEquals(deviceKeysOf(first), deviceKeysOf(phone))
        assertEquals(TrustDecision.TRUSTED, validator.validate(bobPhone, phone, now).trust)
        assertEquals(accountOf(first), aliceStore.getRemoteIdentity("bob"))
    }

    @Test
    fun deviceWithDifferentIdentityIsFlaggedEvenIfUserIsKnown() = runTest {
        aliceStore.recordIdentity("bob", accountOf(bobBundle()))
        val rogue = bundleFor(DeviceIdentity.newAccount(suite, bobPhone), bobPhone, reg = 9001)
        assertFailsWith<ProtocolError.UntrustedIdentity> { validator.validate(bobPhone, rogue, now) }
    }

    @Test
    fun certificateIsBoundToTheDeviceAddress() = runTest {
        // ключът на bob.2 е удостоверен само за bob.2; представен като bob.3 не минава
        val moved = bundleFor(bobIdentity, bobPhone, reg = 9001)
        assertFailsWith<ProtocolError.InvalidSignature> { validator.validate(bobPhone, moved, now) }
    }

    @Test
    fun deviceKeysCannotBeMovedToAnotherAccount() = runTest {
        // сървърът закача ключовете на устройството на Боб към свой акаунт със собствен, валиден сертификат:
        // подписът на устройството покрива ключа на акаунта, затова подмяната се хваща
        val evil = AccountKeyPair.generate(suite)
        val b = bobBundle()
        val foreignCertificate = DeviceCertificate.issue(suite, evil, bobAddr, deviceKeysOf(b))
        assertFailsWith<ProtocolError.InvalidSignature> {
            validator.validate(bobAddr, b.with(certificate = foreignCertificate), now)
        }
        assertNull(aliceStore.getRemoteIdentity("bob"))
    }

    @Test
    fun sameSigningKeyButDifferentDhKeyIsRejectedByTheCertificate() = runTest {
        val b = bobBundle()
        aliceStore.recordIdentity("bob", accountOf(b))
        // валиден подпис от истинския подписващ ключ на устройството, но с друг DH ключ: акаунтът не го е удостоверил
        val evilDh = freshDh()
        val payload = PreKeyBundle.signedPayload(
            b.address, b.registrationId, b.identitySigningKey, evilDh, accountOf(b),
            b.signedPreKeyId, b.signedPreKey, b.signedPreKeyTimestampMillis,
        )
        val sig = suite.signer.sign(bobIdentity.keys.signing.privateKey, payload, PreKeyBundle.signingDomain(1, suite.suiteId))
        val forged = b.with(identityDhKey = evilDh, signature = sig)
        assertFailsWith<ProtocolError.InvalidSignature> { validator.validate(bobAddr, forged, now) }
    }

    @Test
    fun ownOtherDevicesAreTrustedAutomaticallyAndForeignKeysAreNot() = runTest {
        val mine = PeerAddress("alice", 2)
        val ownDevice = bundleFor(DeviceIdentity.create(suite, mine, aliceAccount), mine, reg = 55)
        assertEquals(TrustDecision.TRUSTED, validator.validate(mine, ownDevice, now).trust)

        val impostor = bundleFor(DeviceIdentity.newAccount(suite, mine), mine, reg = 55)
        assertFailsWith<ProtocolError.UntrustedIdentity> { validator.validate(mine, impostor, now) }
    }

    @Test
    fun ownAccountIdentityCannotBeOverwritten() = runTest {
        assertFailsWith<IllegalArgumentException> {
            aliceStore.recordIdentity("alice", AccountKeyPair.generate(suite).publicKey)
        }
    }

    // ---- останалата валидация ----

    @Test
    fun bundleWithoutOneTimePreKeyIsValid() = runTest {
        validator.validate(bobAddr, bobBundle(withOtp = false), now)
    }

    @Test
    fun everySignedFieldIsBoundBySignature() = runTest {
        val b = bobBundle()
        val tampered = listOf(
            b.with(registrationId = b.registrationId + 1),
            b.with(identityDhKey = freshDh()),
            b.with(signedPreKeyId = b.signedPreKeyId + 1),
            b.with(signedPreKey = freshDh()),
            b.with(timestamp = b.signedPreKeyTimestampMillis + 1),
            b.with(signature = b.signedPreKeySignature.also { it[0] = (it[0].toInt() xor 1).toByte() }),
        )
        for (t in tampered) {
            assertFailsWith<ProtocolError.InvalidSignature> { validator.validate(bobAddr, t, now) }
        }
    }

    @Test
    fun signatureIsBoundToTheDeviceAddress() = runTest {
        // подписът е за bob.2; същият bundle, представен като bob.3, не минава
        assertFailsWith<ProtocolError.InvalidSignature> {
            validator.validate(bobPhone, bobBundle().with(address = bobPhone), now)
        }
    }

    @Test
    fun swappedSigningKeyIsRejected() = runTest {
        val other = IdentityKeyPair.generate(suite)
        assertFailsWith<ProtocolError.InvalidSignature> {
            validator.validate(bobAddr, bobBundle().with(identitySigningKey = other.signing.publicKey), now)
        }
    }

    @Test
    fun signatureFromAnotherDomainIsRejected() = runTest {
        val b = bobBundle()
        val foreign = suite.signer.sign(
            bobIdentity.keys.signing.privateKey,
            b.signedPayload(),
            DomainContext(1, DomainPurposes.PREKEY_BUNDLE, byteArrayOf(suite.suiteId.toByte())),
        )
        assertFailsWith<ProtocolError.InvalidSignature> { validator.validate(bobAddr, b.with(signature = foreign), now) }
    }

    @Test
    fun structuralChecks() = runTest {
        val b = bobBundle()
        assertFailsWith<ProtocolError.HandshakeFailed> { validator.validate(PeerAddress("bob", 99), b, now) }
        assertFailsWith<ProtocolError.HandshakeFailed> { validator.validate(bobAddr, b.with(suiteId = 2), now) }
    }

    @Test
    fun expiredAndFutureSignedPreKeys() = runTest {
        val policy = BundlePolicy(maxSignedPreKeyAgeMillis = 1_000, maxClockSkewMillis = 100)
        val v = PreKeyBundleValidator(suite, aliceStore, policy)
        v.validate(bobAddr, bobBundle(ts = now - 1_000), now)
        assertFailsWith<ProtocolError.KeyExpiredOrRotated> { v.validate(bobAddr, bobBundle(ts = now - 1_001), now) }
        v.validate(bobAddr, bobBundle(ts = now + 100), now)
        assertFailsWith<ProtocolError.HandshakeFailed> { v.validate(bobAddr, bobBundle(ts = now + 101), now) }
    }

    @Test
    fun lowOrderDhKeysAreRejected() = runTest {
        val zero = PublicKeyBytes(ByteArray(32))
        val b = bobBundle()
        assertFailsWith<ProtocolError.InvalidPublicKey> { validator.validate(bobAddr, b.with(signedPreKey = zero), now) }
        assertFailsWith<ProtocolError.InvalidPublicKey> { validator.validate(bobAddr, b.with(identityDhKey = zero), now) }
        assertFailsWith<ProtocolError.InvalidPublicKey> { validator.validate(bobAddr, b.with(oneTimePreKey = zero), now) }
    }

    @Test
    fun changedIdentityIsRejectedOrFlaggedByPolicyAndNothingIsStored() = runTest {
        val bundle = bobBundle()
        val impostor = AccountKeyPair.generate(suite).publicKey
        aliceStore.recordIdentity("bob", impostor) // запазен е друг акаунт

        assertFailsWith<ProtocolError.UntrustedIdentity> { validator.validate(bobAddr, bundle, now) }

        val lenient = PreKeyBundleValidator(suite, aliceStore, BundlePolicy(identityChangePolicy = IdentityChangePolicy.ALLOW_WITH_FLAG))
        assertEquals(TrustDecision.UNTRUSTED_CHANGED_KEY, lenient.validate(bobAddr, bundle, now).trust)
        assertEquals(impostor, aliceStore.getRemoteIdentity("bob")) // не е презаписан
    }

    @Test
    fun failedValidationLeavesStoresUntouched() = runTest {
        val bundle = bobBundle()
        assertFailsWith<ProtocolError.InvalidSignature> {
            validator.validate(bobAddr, bundle.with(registrationId = 1), now)
        }
        assertNull(aliceStore.getRemoteIdentity("bob"))
    }
}

class PreKeyStoreTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val factory = PreKeyFactory(suite)

    @Test
    fun oneTimePreKeysAreConsumedExactlyOnce() = runTest {
        val store = InMemoryPreKeyStore()
        val keys = factory.generateOneTimePreKeys(10, 3)
        assertEquals(listOf(10, 11, 12), keys.map { it.id })
        store.storeOneTimePreKeys(keys)
        assertEquals(3, store.oneTimePreKeyCount())
        assertTrue(store.consumeOneTimePreKey(11))
        assertFalse(store.consumeOneTimePreKey(11))
        assertEquals(null, store.loadOneTimePreKey(11))
        assertEquals(2, store.oneTimePreKeyCount())
    }

    @Test
    fun signedPreKeyRoundTripThroughStore() = runTest {
        val identity = DeviceIdentity.newAccount(suite, PeerAddress("a", 1))
        val spk = factory.generateSignedPreKey(identity, PeerAddress("a", 1), 1, 3, 1_000)
        val store = InMemoryPreKeyStore()
        store.storeSignedPreKey(spk)
        assertEquals(3, store.loadSignedPreKey(3)?.id)
        assertEquals(null, store.loadSignedPreKey(4))
    }

    @Test
    fun batchLimitsAreEnforced() {
        assertFailsWith<IllegalArgumentException> { factory.generateOneTimePreKeys(0, 0) }
        assertFailsWith<IllegalArgumentException> { factory.generateOneTimePreKeys(0, PreKeyFactory.MAX_BATCH + 1) }
        assertFailsWith<IllegalArgumentException> { factory.generateOneTimePreKeys(Int.MAX_VALUE, 2) }
    }
}
