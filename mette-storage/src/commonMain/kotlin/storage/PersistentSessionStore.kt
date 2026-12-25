package org.mette.protocol.storage

import org.mette.crypto.Bytes
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.application.port.SessionRepository
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.domain.session.SessionRecord

/**
 * Постоянен сесиен стор. Записите, които трябва да са атомарни с други (пропуснати ключове, prekey-и, доверие,
 * outbox/inbox), минават през [PersistentUnitOfWork].
 */
public class PersistentSessionStore internal constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
    private val skipped: SkippedKeyTable,
) : SessionRepository {
    override suspend fun load(peer: PeerAddress): SessionRecord? =
        blobs.transaction { tx -> readRecord(tx, peer) }

    override suspend fun saveAtomic(peer: PeerAddress, record: SessionRecord) {
        blobs.transaction { tx -> writeRecord(tx, peer, record) }
    }

    /** Изтрива сесиите към peer и пропуснатите им ключове; работи и при повреден запис (не блокира почистването). */
    override suspend fun remove(peer: PeerAddress) {
        blobs.transaction { tx ->
            val record = try {
                readRecord(tx, peer)
            } catch (e: ProtocolError.StorageError) {
                null
            }
            if (record != null) {
                try {
                    (listOf(record.current) + record.previous).forEach { skipped.clearScope(tx, it.sessionId) }
                } finally {
                    record.close()
                }
            }
            val key = StoreKeys.peer(peer)
            tx.delete(Tables.SESSIONS, key)
            tx.delete(Tables.SESSION_INDEX, key)
        }
    }

    override suspend fun sessionRegistrationId(peer: PeerAddress): Int? =
        blobs.transaction { tx ->
            tx.get(Tables.SESSION_INDEX, StoreKeys.peer(peer))?.let { raw ->
                decoding { BinaryReader(raw).u32().toInt() }
            }
        }

    override suspend fun deleteSession(peer: PeerAddress) {
        remove(peer)
    }

    internal fun readRecord(tx: BlobTransaction, peer: PeerAddress): SessionRecord? {
        val key = StoreKeys.peer(peer)
        val sealed = tx.get(Tables.SESSIONS, key) ?: return null
        val plaintext = protector.openFrom(Tables.SESSIONS, key, sealed)
        try {
            return StateCodec.decodeSessionRecord(plaintext)
        } finally {
            plaintext.fill(0)
        }
    }

    internal fun writeRecord(tx: BlobTransaction, peer: PeerAddress, record: SessionRecord) {
        val key = StoreKeys.peer(peer)
        tx.put(Tables.SESSIONS, key, protector.sealTo(Tables.SESSIONS, key, StateCodec.encodeSessionRecord(record)))
        tx.put(Tables.SESSION_INDEX, key, Bytes.u32be(record.current.remoteRegistrationId))
    }
}
