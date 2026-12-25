package org.mette.protocol.domain.keys

import org.mette.crypto.CryptoSuite
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.domain.account.DeviceIdentity

/** Генерира и подписва prekeys и сглобява публичния [PreKeyBundle] (spec §6.1). */
public class PreKeyFactory(private val suite: CryptoSuite) {
    public fun generateSignedPreKey(
        identity: DeviceIdentity,
        address: PeerAddress,
        registrationId: Int,
        id: Int,
        timestampMillis: Long,
        /** Добавя резервен ML-KEM ключ; такъв prekey се публикува само във V3 bundle и не може да бъде свален до V1/V2. */
        postQuantum: Boolean = false,
    ): SignedPreKeyRecord {
        val mlKem = if (postQuantum) suite.mlKem768 ?: throw ProtocolError.PostQuantumUnavailable() else null
        val keyPair = suite.keyAgreement.generateKeyPair()
        val payload = PreKeyBundle.signedPayload(
            address, registrationId, identity.keys.signing.publicKey, identity.keys.dh.publicKey, identity.accountKey,
            id, keyPair.publicKey, timestampMillis,
        )
        val signature = suite.signer.sign(
            identity.keys.signing.privateKey,
            payload,
            PreKeyBundle.signedPreKeyDomain(if (postQuantum) ProtocolVersion.V3 else ProtocolVersion.V1, suite.suiteId),
        )
        val lastResort = mlKem?.generateKeyPair()?.let { mlKemPair ->
            val mlKemPayload = PreKeyBundle.oneTimeMlKemSignedPayload(
                address, registrationId, identity.keys.signing.publicKey, identity.keys.dh.publicKey, identity.accountKey,
                id, mlKemPair.publicKey,
            )
            LastResortMlKemPreKey(
                mlKemPair,
                suite.signer.sign(
                    identity.keys.signing.privateKey, mlKemPayload, PreKeyBundle.lastResortMlKemSigningDomain(suite.suiteId),
                ),
            )
        }
        return SignedPreKeyRecord(id, keyPair, timestampMillis, signature, lastResort)
    }

    public fun generateOneTimePreKeys(startId: Int, count: Int): List<OneTimePreKeyRecord> {
        require(startId >= 0 && count in 1..MAX_BATCH && startId.toLong() + count <= Int.MAX_VALUE) { "invalid batch" }
        return List(count) { OneTimePreKeyRecord(startId + it, suite.keyAgreement.generateKeyPair()) }
    }

    public fun generateOneTimeMlKemPreKeys(startId: Int, count: Int): List<OneTimeMlKemPreKeyRecord> {
        require(startId >= 0 && count in 1..MAX_BATCH && startId.toLong() + count <= Int.MAX_VALUE) { "invalid batch" }
        val mlKem = suite.mlKem768 ?: throw ProtocolError.PostQuantumUnavailable()
        return List(count) { OneTimeMlKemPreKeyRecord(startId + it, mlKem.generateKeyPair()) }
    }

    public fun signOneTimeMlKemPreKey(
        identity: DeviceIdentity,
        address: PeerAddress,
        registrationId: Int,
        record: OneTimeMlKemPreKeyRecord,
    ): OneTimeMlKemPreKeyUpload {
        val payload = PreKeyBundle.oneTimeMlKemSignedPayload(
            address, registrationId, identity.keys.signing.publicKey, identity.keys.dh.publicKey, identity.accountKey,
            record.id, record.keyPair.publicKey,
        )
        val signature = suite.signer.sign(
            identity.keys.signing.privateKey, payload, PreKeyBundle.oneTimeMlKemSigningDomain(suite.suiteId),
        )
        return OneTimeMlKemPreKeyUpload(record.id, record.keyPair.publicKey, signature)
    }

    public fun buildBundle(
        address: PeerAddress,
        registrationId: Int,
        identity: DeviceIdentity,
        signedPreKey: SignedPreKeyRecord,
        oneTimePreKey: OneTimePreKeyRecord? = null,
        oneTimeMlKemPreKey: OneTimeMlKemPreKeyUpload? = null,
    ): PreKeyBundle =
        PreKeyBundle(
            version = when {
                signedPreKey.lastResortMlKem != null -> ProtocolVersion.V3
                oneTimeMlKemPreKey == null -> ProtocolVersion.V1
                else -> ProtocolVersion.V2
            },
            suiteId = suite.suiteId,
            address = address,
            registrationId = registrationId,
            identitySigningKey = identity.keys.signing.publicKey,
            identityDhKey = identity.keys.dh.publicKey,
            certificate = identity.certificate,
            signedPreKeyId = signedPreKey.id,
            signedPreKey = signedPreKey.keyPair.publicKey,
            signedPreKeyTimestampMillis = signedPreKey.timestampMillis,
            signedPreKeySignature = signedPreKey.signature,
            oneTimePreKeyId = oneTimePreKey?.id,
            oneTimePreKey = oneTimePreKey?.keyPair?.publicKey,
            oneTimeMlKemPreKeyId = oneTimeMlKemPreKey?.id,
            oneTimeMlKemPreKey = oneTimeMlKemPreKey?.publicKey,
            oneTimeMlKemPreKeySignature = oneTimeMlKemPreKey?.signature,
            lastResortMlKemPreKey = signedPreKey.lastResortMlKem?.keyPair?.publicKey.takeIf { oneTimeMlKemPreKey == null },
            lastResortMlKemPreKeySignature = signedPreKey.lastResortMlKem?.signature.takeIf { oneTimeMlKemPreKey == null },
        )

    public companion object {
        public const val MAX_BATCH: Int = 1_000
    }
}
