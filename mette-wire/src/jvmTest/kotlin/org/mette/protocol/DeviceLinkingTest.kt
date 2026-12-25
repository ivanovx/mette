package org.mette.protocol

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.jvm.AeadKind
import org.mette.crypto.jvm.JvmCryptoSuite
import org.mette.protocol.domain.account.AccountKeyPair
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.account.DeviceLinkAuthorizer
import org.mette.protocol.domain.account.DeviceLinkInitiator
import org.mette.protocol.domain.account.IdentityKeyPair
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.account.LinkingRequest
import org.mette.protocol.domain.account.LinkingSession
import org.mette.protocol.domain.account.ProvisioningEnvelope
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
    fun newDeviceGetsItsOwnKeyCertifiedWithoutReceivingTheAccountKey() {
        initiator.start(now).use { session ->
            val linked = session.accept(envelopeFor(session)).confirm()
            assertEquals(PeerAddress("alice", 2), linked.address)
            linked.identity.use { device ->
                assertNull(device.account) // ключът на акаунта остава на основното устройство
                assertEquals(account.publicKey, device.accountKey)
                assertEquals(session.request.deviceKeys, device.keys.publicKeys) // ключовете са създадени на новото устройство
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

            // нападател, видял QR кода, удостоверява ключовете със свой акаунт: пликът е валиден, но кодът издава подмяната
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
            assertEquals(account.publicKey, pending.confirm().identity.accountKey)
            assertFailsWith<IllegalStateException> { pending.confirm() }
        }
    }

    @Test
    fun substitutedDeviceKeysAreNotAccepted() {
        initiator.start(now).use { session ->
            // някой подменя ключовете на устройството в заявката: основното удостоверява чужди ключове
            val original = session.request
            val foreignKeys = IdentityKeyPair.generate(suite).publicKeys
            val substituted = LinkingRequest(
                original.version, original.suiteId, original.ephemeralKey, foreignKeys, original.linkId, original.createdAtMillis,
            )
            val envelope = authorizer.authorize(substituted, account, primary, 2, now + 1_000)
            assertFailsWith<ProtocolError.ProvisioningFailed> { session.accept(envelope) }
            // и кодовете за сверяване се различават
            assertNotEquals(
                authorizer.verificationCode(substituted, envelope, account.publicKey),
                authorizer.verificationCode(original, envelope, account.publicKey),
            )
            // верният плик още се приема
            assertEquals(account.publicKey, session.accept(envelopeFor(session)).confirm().identity.accountKey)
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
            assertEquals(account.publicKey, session.accept(good).confirm().identity.accountKey)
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
        val ephemeral = suite.keyAgreement.generateKeyPair().publicKey
        val deviceKeys = IdentityKeyPair.generate(suite).publicKeys
        val lowOrder = PublicKeyBytes(ByteArray(32))
        fun authorize(request: LinkingRequest) = authorizer.authorize(request, account, primary, 2, now)

        authorize(LinkingRequest(1, suite.suiteId, ephemeral, deviceKeys, linkId, now)) // валидната заявка минава
        assertFailsWith<ProtocolError.ProvisioningFailed> {
            authorize(LinkingRequest(1, 2, ephemeral, deviceKeys, linkId, now))
        }
        assertFailsWith<ProtocolError.ProvisioningFailed> {
            authorize(LinkingRequest(1, suite.suiteId, lowOrder, deviceKeys, linkId, now))
        }
        assertFailsWith<ProtocolError.ProvisioningFailed> {
            authorize(LinkingRequest(1, suite.suiteId, ephemeral, IdentityPublicKeys(deviceKeys.signingKey, lowOrder), linkId, now))
        }
    }

    @Test
    fun assignedDeviceIdMustDifferFromThePrimary() {
        initiator.start(now).use { session ->
            assertFailsWith<IllegalArgumentException> { authorizer.authorize(session.request, account, primary, 1, now) }
            assertFailsWith<IllegalArgumentException> { authorizer.authorize(session.request, account, primary, -1, now) }
        }
    }
}
