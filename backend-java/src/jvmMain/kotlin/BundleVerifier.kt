package org.mette.backend

import org.mette.crypto.ConstantTime
import org.mette.crypto.CryptoException
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.keys.OneTimeMlKemPreKeyUpload
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.trust.BundlePolicy
import org.mette.protocol.domain.trust.PreKeyBundleVerifier
import org.mette.protocol.wire.decode

/**
 * Проверка на качени bundles: структура, версия, разрешен suite, адрес = автентикираният потребител/устройство,
 * възраст, валидност на ключовете, сертификатът на устройството и подписите. По желание сверява ключа на акаунта
 * със закачения за потребителя.
 */
public class BundleVerifier
    @JvmOverloads
    constructor(
        allowedSuiteIds: Collection<Int> = listOf(1, 2),
        maxSignedPreKeyAgeMillis: Long = 30L * 24 * 60 * 60 * 1000,
        maxClockSkewMillis: Long = 5L * 60 * 1000,
    ) {
        private val suites = allowedSuiteIds.associateWith { Suites.forId(it) }
        private val verifiers: Map<Int, PreKeyBundleVerifier>

        init {
            require(allowedSuiteIds.isNotEmpty()) { "at least one suite must be allowed" }
            val policy = BundlePolicy(maxSignedPreKeyAgeMillis, maxClockSkewMillis)
            verifiers = suites.mapValues { (_, suite) -> PreKeyBundleVerifier(suite, policy) }
        }

        @JvmOverloads
        @Throws(ProtocolError::class)
        public fun verifyUpload(
            bundleBytes: ByteArray,
            authenticatedUserId: String,
            authenticatedDeviceId: Int,
            nowMillis: Long,
            pinnedAccountKey: ByteArray? = null): VerifiedBundle {
                
            val bundle = PreKeyBundle.decode(bundleBytes)
            val verifier = verifiers[bundle.suiteId] ?: throw ProtocolError.HandshakeFailed()
            
            verifier.verify(PeerAddress(authenticatedUserId, authenticatedDeviceId), bundle, nowMillis)

            if (pinnedAccountKey != null &&
                !ConstantTime.contentEquals(pinnedAccountKey, bundle.certificate.accountKey.key.copyBytes())
            ) {
                throw ProtocolError.UntrustedIdentity()
            }
            
            return VerifiedBundle(
                userId = bundle.address.userId,
                deviceId = bundle.address.deviceId,
                registrationId = bundle.registrationId,
                signingKey = bundle.identitySigningKey.copyBytes(),
                dhKey = bundle.identityDhKey.copyBytes(),
                account = bundle.certificate.accountKey.key.copyBytes(),
                signedPreKeyId = bundle.signedPreKeyId,
                signedPreKeyTimestampMillis = bundle.signedPreKeyTimestampMillis,
                oneTimePreKeyId = bundle.oneTimePreKeyId,
                oneTimeMlKemPreKeyId = bundle.oneTimeMlKemPreKeyId,
            )
        }

        @Throws(ProtocolError::class)
        public fun verifyOneTimeMlKemPreKeyUpload(
            suiteId: Int,
            authenticatedUserId: String,
            authenticatedDeviceId: Int,
            registrationId: Int,
            identitySigningKey: ByteArray,
            identityDhKey: ByteArray,
            accountKey: ByteArray,
            preKey: OneTimeMlKemPreKeyUpload,
        ) {
            require(registrationId >= 0) { "registrationId must be non-negative" }
            val suite = suites[suiteId] ?: throw ProtocolError.HandshakeFailed()
            if (suite.mlKem768 == null) throw ProtocolError.PostQuantumUnavailable()
            val signingKey = try {
                PublicKeyBytes(identitySigningKey)
            } catch (e: IllegalArgumentException) {
                throw ProtocolError.InvalidPublicKey(e)
            }
            val dhKey = try {
                PublicKeyBytes(identityDhKey)
            } catch (e: IllegalArgumentException) {
                throw ProtocolError.InvalidPublicKey(e)
            }
            val account = try {
                AccountPublicKey(PublicKeyBytes(accountKey))
            } catch (e: IllegalArgumentException) {
                throw ProtocolError.InvalidPublicKey(e)
            }
            verifiers.getValue(suiteId).verifyDhPublicKey(dhKey)
            val payload = PreKeyBundle.oneTimeMlKemSignedPayload(
                PeerAddress(authenticatedUserId, authenticatedDeviceId),
                registrationId,
                signingKey,
                dhKey,
                account,
                preKey.id,
                preKey.publicKey,
            )
            val valid = try {
                suite.verifier.verify(
                    signingKey,
                    payload,
                    preKey.signature,
                    PreKeyBundle.oneTimeMlKemSigningDomain(suiteId),
                )
            } catch (e: CryptoException.InvalidPublicKey) {
                throw ProtocolError.InvalidPublicKey(e)
            }
            if (!valid) throw ProtocolError.InvalidSignature()
        }
    }
