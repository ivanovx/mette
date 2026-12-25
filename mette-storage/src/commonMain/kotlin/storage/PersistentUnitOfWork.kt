package org.mette.protocol.storage

import org.mette.protocol.PeerAddress
import org.mette.protocol.application.port.DeliveryRecords
import org.mette.protocol.application.port.ProtocolTransaction
import org.mette.protocol.application.port.StoredProtocolDelivery
import org.mette.protocol.application.port.UnitOfWork
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.handshake.HandshakeKeys
import org.mette.protocol.domain.session.SessionRecord
import org.mette.protocol.domain.session.SkippedKeyPut
import org.mette.protocol.domain.session.SkippedKeyRef

/**
 * [UnitOfWork] върху един [BlobStore]: всяка транзакция е една транзакция на blob store-а. Обхваща сторовете на
 * същия [PersistentState] и [PersistentIdentityKeyStore], отворен със същия [BlobStore] и [AtRestProtector].
 */
public class PersistentUnitOfWork internal constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
    private val sessions: PersistentSessionStore,
    private val skippedKeys: PersistentSkippedKeyCache,
    private val skipped: SkippedKeyTable,
    private val preKeys: PersistentPreKeyStore,
    private val devices: PersistentDeviceDirectory,
    maxDeliveryPayloadBytes: Int,
) : UnitOfWork {
    private val remoteIdentities = SealedTable(protector, Tables.REMOTE_IDENTITIES)
    private val outbox = DeliveryTable(protector, Tables.OUTBOX, maxDeliveryPayloadBytes)
    private val inbox = DeliveryTable(protector, Tables.INBOX, maxDeliveryPayloadBytes)

    override fun manages(repository: Any): Boolean = when (repository) {
        is PersistentIdentityKeyStore -> repository.sharesStorage(blobs, protector)
        else -> repository === sessions || repository === skippedKeys || repository === preKeys ||
            repository === devices
    }

    override suspend fun <T> transaction(block: (ProtocolTransaction) -> T): T =
        blobs.transaction { tx -> block(Transaction(tx)) }

    private inner class Transaction(private val tx: BlobTransaction) : ProtocolTransaction {
        override val outbox: DeliveryRecords = Records(tx, this@PersistentUnitOfWork.outbox)
        override val inbox: DeliveryRecords = Records(tx, this@PersistentUnitOfWork.inbox)

        override fun saveSession(peer: PeerAddress, record: SessionRecord) {
            sessions.writeRecord(tx, peer, record)
        }

        override fun applySkippedKeys(put: List<SkippedKeyPut>, remove: List<SkippedKeyRef>) {
            skipped.apply(tx, put, remove)
        }

        override fun acceptHandshake(keys: HandshakeKeys) {
            preKeys.acceptHandshake(tx, keys)
        }

        override fun remoteIdentity(userId: String): IdentityPublicKeys? =
            remoteIdentities.read(tx, StoreKeys.user(userId), StateCodec::decodeRemoteIdentity)

        override fun recordRemoteIdentity(userId: String, identity: IdentityPublicKeys) {
            remoteIdentities.put(tx, StoreKeys.user(userId), StateCodec.encodeRemoteIdentity(identity))
        }
    }

    private class Records(private val tx: BlobTransaction, private val table: DeliveryTable) : DeliveryRecords {
        override fun load(peer: PeerAddress, messageId: String): StoredProtocolDelivery? = table.read(tx, peer, messageId)

        override fun store(peer: PeerAddress, messageId: String, delivery: StoredProtocolDelivery) {
            table.write(tx, peer, messageId, delivery)
        }

        override fun delete(peer: PeerAddress, messageId: String) {
            table.delete(tx, peer, messageId)
        }
    }
}
