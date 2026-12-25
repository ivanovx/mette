package org.mette.protocol.storage

import org.mette.crypto.Bytes
import org.mette.crypto.MlKem768PublicKey
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.ProtocolError
import org.mette.protocol.application.port.PreKeyRepository
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.domain.handshake.HandshakeKeys
import org.mette.protocol.domain.keys.OneTimeMlKemPreKeyRecord
import org.mette.protocol.domain.keys.OneTimeMlKemPreKeyUpload
import org.mette.protocol.domain.keys.OneTimePreKeyRecord
import org.mette.protocol.domain.keys.OneTimePreKeyUpload
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.keys.PreKeyFactory
import org.mette.protocol.domain.keys.PreKeyKind
import org.mette.protocol.domain.keys.SignedPreKeyInfo
import org.mette.protocol.domain.keys.SignedPreKeyRecord
import org.mette.protocol.wire.decode

public class PersistentPreKeyStore internal constructor(
    private val blobs: BlobStore,
    protector: AtRestProtector,
) : PreKeyRepository {
    private val signed = SealedTable(protector, Tables.SIGNED_PREKEYS)
    private val oneTime = SealedTable(protector, Tables.ONE_TIME_PREKEYS)
    private val oneTimeMlKem = SealedTable(protector, Tables.ONE_TIME_ML_KEM_PREKEYS)
    private val pendingOneTime = SealedTable(protector, Tables.PENDING_ONE_TIME_PREKEY_UPLOADS)
    private val pendingMlKem = SealedTable(protector, Tables.PENDING_ONE_TIME_ML_KEM_UPLOADS)

    internal fun belongsTo(store: BlobStore): Boolean = blobs === store

    /** Консумира еднократните ключове на handshake-а или, ако няма такива, го запомня — в транзакцията на сесията. */
    internal fun acceptHandshake(tx: BlobTransaction, keys: HandshakeKeys) {
        if (!keys.needsReplayRecord) {
            if (!consumeOneTimePreKeys(tx, keys.oneTimePreKeyId, keys.oneTimeMlKemPreKeyId)) throw ProtocolError.HandshakeFailed()
            return
        }
        // signed prekey-ят може да е изтрит след зареждането му; без него записът за handshake-а вече го няма
        if (!signed.contains(tx, keys.signedPreKeyId.toString())) throw ProtocolError.KeyExpiredOrRotated()
        val key = StoreKeys.handshake(keys.signedPreKeyId, keys.baseKey)
        if (tx.get(Tables.ACCEPTED_HANDSHAKES, key) != null) throw ProtocolError.ReplayDetected()
        tx.put(Tables.ACCEPTED_HANDSHAKES, key, byteArrayOf(HANDSHAKE_VERSION))
    }

    internal fun consumeOneTimePreKeys(
        tx: BlobTransaction,
        classicalKeyId: Int?,
        mlKemKeyId: Int?,
    ): Boolean {
        val classicalKey = classicalKeyId?.toString()
        val mlKemKey = mlKemKeyId?.toString()
        if (classicalKey != null && !oneTime.contains(tx, classicalKey)) return false
        if (mlKemKey != null && !oneTimeMlKem.contains(tx, mlKemKey)) return false
        if (classicalKey != null) oneTime.delete(tx, classicalKey)
        if (mlKemKey != null) oneTimeMlKem.delete(tx, mlKemKey)
        return true
    }

    // ---------------------------------------------------------------- signed

    override suspend fun storeSignedPreKey(record: SignedPreKeyRecord) {
        blobs.transaction { tx -> signed.put(tx, record.id.toString(), StateCodec.encodeSignedPreKey(record)) }
    }

    override suspend fun loadSignedPreKey(keyId: Int): SignedPreKeyRecord? =
        blobs.transaction { tx -> signed.read(tx, keyId.toString(), StateCodec::decodeSignedPreKey) }

    override suspend fun listSignedPreKeys(): List<SignedPreKeyInfo> =
        blobs.transaction { tx ->
            signed.readAll(tx) { _, plaintext ->
                val record = StateCodec.decodeSignedPreKey(plaintext)
                try {
                    SignedPreKeyInfo(record.id, record.timestampMillis, record.lastResortMlKem != null)
                } finally {
                    record.close()
                }
            }.sortedBy { it.id }
        }

    override suspend fun deleteSignedPreKey(keyId: Int): Boolean =
        blobs.transaction { tx ->
            tx.scan(Tables.ACCEPTED_HANDSHAKES, StoreKeys.handshakePrefix(keyId))
                .forEach { tx.delete(Tables.ACCEPTED_HANDSHAKES, it.key) }
            signed.remove(tx, keyId.toString())
        }

    // ---------------------------------------------------------------- one-time (X25519)

    override suspend fun storeOneTimePreKeys(records: List<OneTimePreKeyRecord>) {
        blobs.transaction { tx -> records.forEach { putOneTime(tx, it) } }
    }

    override suspend fun storeOneTimePreKeysForUpload(records: List<OneTimePreKeyRecord>) {
        require(records.size == records.map { it.id }.toSet().size && records.all { it.id >= 0 }) {
            "prekey upload IDs must be unique and non-negative"
        }
        blobs.transaction { tx ->
            for (record in records) {
                putOneTime(tx, record)
                putUpload(tx, pendingOneTime, record.id, record.keyPair.publicKey.copyBytes())
            }
        }
    }

    override suspend fun listPendingOneTimePreKeyUploads(): List<OneTimePreKeyUpload> =
        blobs.transaction { tx ->
            readUploads(tx, pendingOneTime, "invalid pending prekey ID") { id, reader ->
                OneTimePreKeyUpload(id, reader.bytes(PublicKeyBytes.SIZE))
            }.sortedBy { it.id }
        }

    override suspend fun loadOneTimePreKey(keyId: Int): OneTimePreKeyRecord? =
        blobs.transaction { tx -> oneTime.read(tx, keyId.toString(), StateCodec::decodeOneTimePreKey) }

    override suspend fun consumeOneTimePreKey(keyId: Int): Boolean =
        blobs.transaction { tx -> oneTime.remove(tx, keyId.toString()) }

    override suspend fun oneTimePreKeyCount(): Int = blobs.transaction { tx -> oneTime.count(tx) }

    // ---------------------------------------------------------------- one-time (ML-KEM-768)

    override suspend fun storeOneTimeMlKemPreKeys(records: List<OneTimeMlKemPreKeyRecord>) {
        blobs.transaction { tx -> records.forEach { putOneTimeMlKem(tx, it) } }
    }

    override suspend fun storeOneTimeMlKemPreKeysForUpload(
        records: List<OneTimeMlKemPreKeyRecord>,
        uploads: List<OneTimeMlKemPreKeyUpload>,
    ) {
        require(records.size == records.map { it.id }.toSet().size)
        require(records.all { it.id >= 0 } && uploads.all { it.id >= 0 })
        require(uploads.size == uploads.map { it.id }.toSet().size)
        require(records.map { it.id }.toSet() == uploads.map { it.id }.toSet()) {
            "each ML-KEM key must have exactly one upload record"
        }
        val uploadsById = uploads.associateBy { it.id }
        blobs.transaction { tx ->
            for (record in records) {
                putOneTimeMlKem(tx, record)
                val upload = checkNotNull(uploadsById[record.id])
                putUpload(tx, pendingMlKem, record.id, upload.publicKey.copyBytes(), upload.signature)
            }
        }
    }

    override suspend fun listPendingOneTimeMlKemPreKeyUploads(): List<OneTimeMlKemPreKeyUpload> =
        blobs.transaction { tx ->
            readUploads(tx, pendingMlKem, "invalid pending ML-KEM prekey ID") { id, reader ->
                OneTimeMlKemPreKeyUpload(
                    id,
                    MlKem768PublicKey(reader.bytes(MlKem768PublicKey.PUBLIC_KEY_SIZE)),
                    reader.bytes(PreKeyBundle.SIGNATURE_SIZE),
                )
            }.sortedBy { it.id }
        }

    override suspend fun loadOneTimeMlKemPreKey(keyId: Int): OneTimeMlKemPreKeyRecord? =
        blobs.transaction { tx -> oneTimeMlKem.read(tx, keyId.toString(), StateCodec::decodeOneTimeMlKemPreKey) }

    override suspend fun consumeOneTimeMlKemPreKey(keyId: Int): Boolean =
        blobs.transaction { tx -> oneTimeMlKem.remove(tx, keyId.toString()) }

    override suspend fun oneTimeMlKemPreKeyCount(): Int = blobs.transaction { tx -> oneTimeMlKem.count(tx) }

    // ---------------------------------------------------------------- shared

    override suspend fun acknowledgeOneTimePreKeyUploads(classicalIds: Set<Int>, mlKemIds: Set<Int>) {
        require(classicalIds.all { it >= 0 } && mlKemIds.all { it >= 0 }) { "prekey IDs must be non-negative" }
        blobs.transaction { tx ->
            classicalIds.forEach { pendingOneTime.delete(tx, it.toString()) }
            mlKemIds.forEach { pendingMlKem.delete(tx, it.toString()) }
        }
    }

    override suspend fun consumeOneTimePreKeys(classicalKeyId: Int?, mlKemKeyId: Int?): Boolean =
        blobs.transaction { tx -> consumeOneTimePreKeys(tx, classicalKeyId, mlKemKeyId) }

    override suspend fun allocateIds(kind: PreKeyKind, count: Int): Int {
        require(count in 1..PreKeyFactory.MAX_BATCH) { "invalid count" }
        return blobs.transaction { tx ->
            val key = when (kind) {
                PreKeyKind.SIGNED -> "prekey-id-signed"
                PreKeyKind.ONE_TIME -> "prekey-id-onetime"
                PreKeyKind.ONE_TIME_ML_KEM -> "prekey-id-onetime-mlkem"
            }
            val first = tx.get(Tables.META, key)?.let { decoding { BinaryReader(it).u32() } } ?: 1L
            if (first + count - 1 > Int.MAX_VALUE) {
                throw ProtocolError.StorageError(IllegalStateException("prekey id space exhausted"))
            }
            val w = BinaryWriter(4)
            w.u32(first + count)
            tx.put(Tables.META, key, w.toByteArray())
            first.toInt()
        }
    }

    private fun putOneTime(tx: BlobTransaction, record: OneTimePreKeyRecord) =
        oneTime.put(tx, record.id.toString(), StateCodec.encodeOneTimePreKey(record))

    private fun putOneTimeMlKem(tx: BlobTransaction, record: OneTimeMlKemPreKeyRecord) =
        oneTimeMlKem.put(tx, record.id.toString(), StateCodec.encodeOneTimeMlKemPreKey(record))

    /** upload = version u8 | публичните полета с фиксирана дължина */
    private fun putUpload(tx: BlobTransaction, table: SealedTable, id: Int, vararg fields: ByteArray) =
        table.put(tx, id.toString(), Bytes.concat(byteArrayOf(UPLOAD_VERSION), *fields))

    private fun <T> readUploads(
        tx: BlobTransaction,
        table: SealedTable,
        invalidId: String,
        decode: (id: Int, reader: BinaryReader) -> T,
    ): List<T> =
        table.readAll(tx) { key, plaintext ->
            val id = key.toIntOrNull()?.takeIf { it >= 0 }
                ?: throw ProtocolError.StorageError(IllegalStateException(invalidId))
            decoding {
                val reader = BinaryReader(plaintext)
                if (reader.u8() != UPLOAD_VERSION.toInt()) throw ProtocolError.MalformedPacket()
                decode(id, reader).also { reader.requireFullyConsumed() }
            }
        }

    private companion object {
        const val UPLOAD_VERSION: Byte = 1
        const val HANDSHAKE_VERSION: Byte = 1
    }
}
