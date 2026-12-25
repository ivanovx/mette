package org.mette.protocol.domain.trust

import org.mette.crypto.CryptoException
import org.mette.crypto.CryptoSuite
import org.mette.crypto.DomainContext
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.InternalMetteApi
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.domain.account.DeviceCertificate
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.keys.PreKeyBundle

/**
 * Проверка bundle без trust state: структура, версия, suite, адрес, възраст, DH ключове, сертификатът на
 * устройството от акаунта и подписите на устройството.
 */
public class PreKeyBundleVerifier(
    private val suite: CryptoSuite,
    private val policy: BundlePolicy = BundlePolicy(),
) {
    public fun verify(expectedPeer: PeerAddress, bundle: PreKeyBundle, nowMillis: Long) {
        if (bundle.version !in ProtocolVersion.V1..ProtocolVersion.V3) {
            throw ProtocolError.UnsupportedVersion(bundle.version)
        }
        if (bundle.suiteId != suite.suiteId) throw ProtocolError.HandshakeFailed()
        if (bundle.address != expectedPeer) throw ProtocolError.HandshakeFailed()

        val age = nowMillis - bundle.signedPreKeyTimestampMillis
        if (age < -policy.maxClockSkewMillis) throw ProtocolError.HandshakeFailed()
        if (age > policy.maxSignedPreKeyAgeMillis) throw ProtocolError.KeyExpiredOrRotated()

        verifyDhPublicKeys(listOfNotNull(bundle.identityDhKey, bundle.signedPreKey, bundle.oneTimePreKey))

        if (bundle.version != ProtocolVersion.V1 && suite.mlKem768 == null) {
            throw ProtocolError.PostQuantumUnavailable()
        }
        if (bundle.version == ProtocolVersion.V1 && policy.requirePostQuantum) {
            throw ProtocolError.PostQuantumUnavailable()
        }

        suite.requireValidCertificate(
            bundle.certificate,
            bundle.address,
            IdentityPublicKeys(bundle.identitySigningKey, bundle.identityDhKey),
        )
        suite.requireValidSignature(
            bundle.identitySigningKey,
            bundle.signedPayload(),
            bundle.signedPreKeySignature,
            PreKeyBundle.signedPreKeyDomain(bundle.version, bundle.suiteId),
        )

        if (bundle.oneTimeMlKemPreKey != null) {
            suite.requireValidSignature(
                bundle.identitySigningKey,
                bundle.oneTimeMlKemSignedPayload(),
                checkNotNull(bundle.oneTimeMlKemPreKeySignature),
                PreKeyBundle.oneTimeMlKemSigningDomain(bundle.suiteId),
            )
        }
        bundle.lastResortMlKemPreKey?.let { lastResort ->
            suite.requireValidSignature(
                bundle.identitySigningKey,
                PreKeyBundle.oneTimeMlKemSignedPayload(
                    bundle.address, bundle.registrationId, bundle.identitySigningKey, bundle.identityDhKey,
                    bundle.certificate.accountKey, bundle.signedPreKeyId, lastResort,
                ),
                checkNotNull(bundle.lastResortMlKemPreKeySignature),
                PreKeyBundle.lastResortMlKemSigningDomain(bundle.suiteId),
            )
        }
    }

    /** Провайдър-агностична проверка: DH с еднократен ключ; нискоредов резултат => InvalidPublicKey. */
    public fun verifyDhPublicKey(key: PublicKeyBytes): Unit = verifyDhPublicKeys(listOf(key))

    /** Един пробен ключ стига за всички: дали точката е от малък ред не зависи от (clamp-натия) скалар. */
    private fun verifyDhPublicKeys(keys: List<PublicKeyBytes>) {
        val probe = suite.keyAgreement.generateKeyPair()
        try {
            for (key in keys) suite.keyAgreement.agree(probe.privateKey, key).wipe()
        } catch (e: CryptoException.InvalidPublicKey) {
            throw ProtocolError.InvalidPublicKey(e)
        } finally {
            probe.close()
        }
    }
}

/** Проверява подпис и превежда отказа в [ProtocolError]. */
@InternalMetteApi
public fun CryptoSuite.requireValidSignature(
    publicKey: PublicKeyBytes,
    payload: ByteArray,
    signature: ByteArray,
    domain: DomainContext,
) {
    val valid = try {
        verifier.verify(publicKey, payload, signature, domain)
    } catch (e: CryptoException.InvalidPublicKey) {
        throw ProtocolError.InvalidPublicKey(e)
    }
    if (!valid) throw ProtocolError.InvalidSignature()
}

/** Проверява, че [certificate] удостоверява [keys] за устройството [device]; иначе [ProtocolError.InvalidSignature]. */
@InternalMetteApi
public fun CryptoSuite.requireValidCertificate(
    certificate: DeviceCertificate,
    device: PeerAddress,
    keys: IdentityPublicKeys,
): Unit = requireValidSignature(
    certificate.accountKey.key,
    DeviceCertificate.statement(device, keys),
    certificate.signature,
    DeviceCertificate.SIGNING_DOMAIN,
)
