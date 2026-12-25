package org.mette.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import org.mette.crypto.DomainContext
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.jvm.AeadKind
import org.mette.crypto.jvm.JvmCryptoSuite
import org.mette.protocol.domain.account.AccountKeyPair
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.account.DeviceLinkAuthorizer
import org.mette.protocol.domain.account.DeviceLinkInitiator
import org.mette.protocol.domain.account.IdentityKeyPair
import org.mette.protocol.domain.account.LinkingRequest
import org.mette.protocol.domain.account.LinkingSession
import org.mette.protocol.domain.account.ProvisioningEnvelope
import org.mette.protocol.domain.account.verifyConsistency
import org.mette.protocol.domain.trust.requireValidCertificate
import org.mette.protocol.wire.decode
import org.mette.protocol.wire.encode

class DeviceLinkingTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val initiator = DeviceLinkInitiator(suite)
    private val authorizer = DeviceLinkAuthorizer(suite)
    private val primary = PeerAddress("alice", 1)
    private val account = AccountKeyPair.generate(suite)
    private val now = 1_800_000_000_000L

    private fun envelopeFor(session: LinkingSession, at: Long = now + 1_000, assigned: Int = 2): ProvisioningEnvelope {
        val request = LinkingRequest.decode(session.request.encode()) // през wire (QR)
        return ProvisioningEnvelope.decode(authorizer.authorize(request, account, primary, assigned, at).encode())
    }

    @Test
    fun newDeviceReceivesTheAccountKeyAndCreatesItsOwnDeviceKey() {
        initiator.start(now).use { session ->
            val linked = session.accept(envelopeFor(session)).confirm()
            assertEquals(PeerAddress("alice", 2), linked.address)
            assertEquals(account.publicKey, linked.account.publicKey)

            // прехвърленият частен ключ на акаунта наистина работи с публичния
            val msg = "hello".encodeToByteArray()
            val domain = DomainContext(1, "test/check")
            val sig = suite.signer.sign(linked.account.signing.privateKey, msg, domain)
            assertTrue(suite.verifier.verify(account.publicKey.key, msg, sig, domain))

            // новото устройство има собствен ключ, удостоверен от акаунта за неговия адрес
            linked.createDeviceIdentity(suite).use { device ->
                assertEquals(account.publicKey, device.accountKey)
                suite.requireValidCertificate(device.certificate, linked.address, device.keys.publicKeys)
                assertFailsWith<ProtocolError.InvalidSignature> {
                    suite.requireValidCertificate(device.certificate, primary, device.keys.publicKeys)
                }
                DeviceIdentity.create(suite, primary, account).use { primaryDevice ->
                    assertNotEquals(primaryDevice.keys.publicKeys, device.keys.publicKeys)
                }
            }
        }
    }

    @Test
    fun bothDevicesShowTheSameCodeOnlyForTheSameEnvelopeAndAccount() {
        initiator.start(now).use { session ->
            val envelope = envelopeFor(session)
            val shown = authorizer.verificationCode(session.request, envelope, account.publicKey)
            assertTrue(Regex("[0-9]{5}( [0-9]{5}){5}").matches(shown))

            // нападател, видял QR кода, праща свой плик със свой акаунт: той е валиден, но кодът издава подмяната
            val attacker = AccountKeyPair.generate(suite)
            val forged = authorizer.authorize(session.request, attacker, primary, 2, now + 1_000)
            val pending = session.accept(forged)
            assertTrue(pending.verificationCode != shown)
            pending.close()
            assertFailsWith<IllegalStateException> { pending.confirm() }
        }
        initiator.start(now).use { session ->
            val envelope = envelopeFor(session)
            val pending = session.accept(envelope)
            assertEquals(authorizer.verificationCode(session.request, envelope, account.publicKey), pending.verificationCode)
            assertEquals(account.publicKey, pending.confirm().account.publicKey)
            assertFailsWith<IllegalStateException> { pending.confirm() }
        }
    }

    @Test
    fun anEavesdroppingDeviceCannotDecrypt() {
        initiator.start(now).use { real ->
            initiator.start(now).use { eavesdropper ->
                val envelope = envelopeFor(real)
                assertFailsWith<ProtocolError.ProvisioningFailed> { eavesdropper.accept(envelope) }
            }
        }
    }

    @Test
    fun tamperedEnvelopesAreRejectedAndSessionStaysUsable() {
        initiator.start(now).use { session ->
            val good = envelopeFor(session)
            val flipped = good.ciphertext.also { it[0] = (it[0].toInt() xor 1).toByte() }
            assertFailsWith<ProtocolError.ProvisioningFailed> {
                session.accept(ProvisioningEnvelope(1, good.suiteId, good.senderEphemeralKey, flipped))
            }
            val otherSender = suite.keyAgreement.generateKeyPair().publicKey
            assertFailsWith<ProtocolError.ProvisioningFailed> {
                session.accept(ProvisioningEnvelope(1, good.suiteId, otherSender, good.ciphertext))
            }
            // верният плик още се приема
            assertEquals(account.publicKey, session.accept(good).confirm().account.publicKey)
        }
    }

    @Test
    fun sessionIsSingleUse() {
        initiator.start(now).use { session ->
            val envelope = envelopeFor(session)
            session.accept(envelope)
            assertFailsWith<IllegalStateException> { session.accept(envelope) }
        }
        val closed = initiator.start(now)
        val envelope = envelopeFor(closed)
        closed.close()
        assertFailsWith<IllegalStateException> { closed.accept(envelope) }
    }

    @Test
    fun staleAndFutureRequestsAreRefused() {
        initiator.start(now).use { session ->
            val request = session.request
            authorizer.authorize(request, account, primary, 2, now + 5L * 60 * 1000) // точно на границата
            assertFailsWith<ProtocolError.ProvisioningFailed> {
                authorizer.authorize(request, account, primary, 2, now + 5L * 60 * 1000 + 1)
            }
            authorizer.authorize(request, account, primary, 2, now - 60_000)
            assertFailsWith<ProtocolError.ProvisioningFailed> {
                authorizer.authorize(request, account, primary, 2, now - 60_001)
            }
        }
    }

    @Test
    fun foreignSuiteAndLowOrderKeysAreRefused() {
        val linkId = ByteArray(16) { 1 }
        assertFailsWith<ProtocolError.ProvisioningFailed> {
            authorizer.authorize(
                LinkingRequest(1, 2, suite.keyAgreement.generateKeyPair().publicKey, linkId, now), account, primary, 2, now,
            )
        }
        assertFailsWith<ProtocolError.ProvisioningFailed> {
            authorizer.authorize(
                LinkingRequest(1, suite.suiteId, PublicKeyBytes(ByteArray(32)), linkId, now), account, primary, 2, now,
            )
        }
    }

    @Test
    fun assignedDeviceIdMustDifferFromThePrimary() {
        initiator.start(now).use { session ->
            assertFailsWith<IllegalArgumentException> { authorizer.authorize(session.request, account, primary, 1, now) }
            assertFailsWith<IllegalArgumentException> { authorizer.authorize(session.request, account, primary, -1, now) }
        }
    }

    @Test
    fun inconsistentAccountKeyIsDetected() {
        account.verifyConsistency(suite) // валидната двойка минава
        val other = AccountKeyPair.generate(suite)
        val mismatched = AccountKeyPair(KeyPairBytes(account.signing.privateKey, other.signing.publicKey))
        assertFailsWith<ProtocolError.ProvisioningFailed> { mismatched.verifyConsistency(suite) }
    }

    @Test
    fun inconsistentIdentityIsDetected() {
        val identity = IdentityKeyPair.generate(suite)
        val other = IdentityKeyPair.generate(suite)
        identity.verifyConsistency(suite) // валидната двойка минава
        val badSigning = IdentityKeyPair(KeyPairBytes(identity.signing.privateKey, other.signing.publicKey), identity.dh)
        val badDh = IdentityKeyPair(identity.signing, KeyPairBytes(identity.dh.privateKey, other.dh.publicKey))
        assertFailsWith<ProtocolError.ProvisioningFailed> { badSigning.verifyConsistency(suite) }
        assertFailsWith<ProtocolError.ProvisioningFailed> { badDh.verifyConsistency(suite) }
    }
}
