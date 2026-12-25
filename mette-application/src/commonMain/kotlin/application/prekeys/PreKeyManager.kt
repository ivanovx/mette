package org.mette.protocol.application.prekeys

import org.mette.crypto.CryptoSuite
import org.mette.protocol.application.port.Clock
import org.mette.protocol.application.port.IdentityRepository
import org.mette.protocol.application.port.PreKeyRepository
import org.mette.protocol.domain.keys.PreKeyFactory
import org.mette.protocol.domain.keys.PreKeyKind
import org.mette.protocol.domain.keys.PreKeyPolicy
import org.mette.protocol.domain.keys.SignedPreKeyInfo
import org.mette.protocol.wire.encode

/**
 * Поддържа prekeys на устройството: ротира signed prekey, изтрива остарелите след срока на задържане и попълва
 * one-time prekeys според броя, който реално има сървърът. ID-тата идват от монотонен брояч в [PreKeyRepository]
 * ([PreKeyRepository.allocateIds]) и никога не се повтарят. Вика се при старт и периодично (напр. на няколко часа);
 * не бива да се изпълнява паралелно със себе си.
 */
public class PreKeyManager(
    private val suite: CryptoSuite,
    private val identities: IdentityRepository,
    private val preKeys: PreKeyRepository,
    private val policy: PreKeyPolicy = PreKeyPolicy(),
    private val clock: Clock,
) {
    /** Bundle (без one-time prekey) с ТЕКУЩИЯ signed prekey — за първа регистрация или повторно качване; `null` ако още няма. */
    public suspend fun currentSignedPreKeyBundle(): ByteArray? {
        val newest = newestOf(preKeys.listSignedPreKeys()) ?: return null
        val record = preKeys.loadSignedPreKey(newest.id) ?: return null
        try {
            return PreKeyFactory(suite).buildBundle(
                identities.getLocalAddress(), identities.getRegistrationId(), identities.getLocalIdentity(), record, null,
            ).encode()
        } finally {
            record.close()
        }
    }

    /** Removes upload retries only after the server confirms the corresponding IDs. */
    public suspend fun acknowledgePublishedOneTimePreKeys(
        classicalIds: Set<Int> = emptySet(),
        mlKemIds: Set<Int> = emptySet(),
    ) {
        preKeys.acknowledgeOneTimePreKeyUploads(classicalIds, mlKemIds)
    }

    /**
     * Попълва класическите prekeys и, когато е подаден [serverOneTimeMlKemPreKeyCount], ML-KEM prekeys.
     *
     * @param serverOneTimePreKeyCount авторитетният брой класически one-time prekeys на сървъра
     * @param serverOneTimeMlKemPreKeyCount авторитетният брой еднократни ML-KEM ключове; `null` изключва поддръжката им
     */
    public suspend fun maintain(
        serverOneTimePreKeyCount: Int,
        serverOneTimeMlKemPreKeyCount: Int? = null,
    ): PreKeyMaintenance {
        require(serverOneTimePreKeyCount >= 0) { "server count must be non-negative" }
        require(serverOneTimeMlKemPreKeyCount == null || serverOneTimeMlKemPreKeyCount >= 0) {
            "ML-KEM server count must be non-negative"
        }
        val now = clock.nowMillis()
        val factory = PreKeyFactory(suite)
        val address = identities.getLocalAddress()
        val identity = identities.getLocalIdentity()
        val registrationId = identities.getRegistrationId()

        // 1) signed prekey: нов при липса, изтекъл интервал или ако текущият още няма резервен ML-KEM ключ
        val existing = preKeys.listSignedPreKeys()
        val newest = newestOf(existing)
        val postQuantum = policy.postQuantumSignedPreKeys && suite.mlKem768 != null
        var bundleBytes: ByteArray? = null
        val currentId: Int
        if (newest == null || now - newest.timestampMillis >= policy.signedPreKeyRotationMillis ||
            (postQuantum && !newest.postQuantum)
        ) {
            val id = preKeys.allocateIds(PreKeyKind.SIGNED, 1)
            val record = factory.generateSignedPreKey(identity, address, registrationId, id, now, postQuantum)
            try {
                preKeys.storeSignedPreKey(record)
                bundleBytes = factory.buildBundle(address, registrationId, identity, record, null).encode()
            } finally {
                record.close()
            }
            currentId = id
        } else {
            currentId = newest.id
        }

        // 2) остарели signed prekeys (никога текущият)
        val deleted = ArrayList<Int>()
        for (info in existing) {
            if (info.id != currentId && now - info.timestampMillis > policy.signedPreKeyRetentionMillis) {
                if (preKeys.deleteSignedPreKey(info.id)) deleted += info.id
            }
        }

        // 3) one-time prekeys според броя на сървъра
        if (serverOneTimePreKeyCount < policy.oneTimePreKeyLowWatermark) {
            val pendingCount = preKeys.listPendingOneTimePreKeyUploads().size
            val count = (policy.oneTimePreKeyTarget - serverOneTimePreKeyCount - pendingCount).coerceAtLeast(0)
            if (count > 0) {
                val first = preKeys.allocateIds(PreKeyKind.ONE_TIME, count)
                val records = factory.generateOneTimePreKeys(first, count)
                try {
                    preKeys.storeOneTimePreKeysForUpload(records)
                } finally {
                    records.forEach { it.close() }
                }
            }
        }

        if (serverOneTimeMlKemPreKeyCount != null &&
            serverOneTimeMlKemPreKeyCount < policy.oneTimePreKeyLowWatermark
        ) {
            val pendingCount = preKeys.listPendingOneTimeMlKemPreKeyUploads().size
            val count = (policy.oneTimePreKeyTarget - serverOneTimeMlKemPreKeyCount - pendingCount).coerceAtLeast(0)
            if (count > 0) {
                val first = preKeys.allocateIds(PreKeyKind.ONE_TIME_ML_KEM, count)
                val records = factory.generateOneTimeMlKemPreKeys(first, count)
                try {
                    val signedUploads = records.map {
                        factory.signOneTimeMlKemPreKey(identity, address, registrationId, it)
                    }
                    preKeys.storeOneTimeMlKemPreKeysForUpload(records, signedUploads)
                } finally {
                    records.forEach { it.close() }
                }
            }
        }
        val pendingClassicalUploads = preKeys.listPendingOneTimePreKeyUploads()
            .sortedBy { it.id }
        val pendingMlKemUploads = preKeys.listPendingOneTimeMlKemPreKeyUploads().sortedBy { it.id }
        return PreKeyMaintenance(bundleBytes, pendingClassicalUploads, deleted, pendingMlKemUploads)
    }

    private fun newestOf(infos: List<SignedPreKeyInfo>): SignedPreKeyInfo? =
        infos.maxWithOrNull(compareBy({ it.timestampMillis }, { it.id }))
}
