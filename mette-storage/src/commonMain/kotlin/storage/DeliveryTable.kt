package org.mette.protocol.storage

import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.application.ProtocolDeliveryIds
import org.mette.protocol.application.port.ProtocolDeliveryStatus
import org.mette.protocol.application.port.StoredProtocolDelivery
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.codec.BinaryWriter

/** Запечатаните outbox/inbox записи в таблица [table]: само кодиране; правилата за повторение са в приложението. */
internal class DeliveryTable(
    private val protector: AtRestProtector,
    private val table: String,
    private val maxPayloadBytes: Int,
) {
    fun read(tx: BlobTransaction, peer: PeerAddress, messageId: String): StoredProtocolDelivery? {
        ProtocolDeliveryIds.validate(messageId)
        val key = StoreKeys.delivery(peer, messageId)
        val sealed = tx.get(table, key) ?: return null
        val plaintext = protector.openFrom(table, key, sealed)
        try {
            return decoding {
                val reader = BinaryReader(plaintext)
                if (reader.u8() != RECORD_VERSION) throw ProtocolError.StorageError()
                val status = when (reader.u8()) {
                    PENDING -> ProtocolDeliveryStatus.PENDING
                    ACKNOWLEDGED -> ProtocolDeliveryStatus.ACKNOWLEDGED
                    else -> throw ProtocolError.StorageError()
                }
                val digest = reader.bytes(StoredProtocolDelivery.REQUEST_DIGEST_SIZE)
                val payload = reader.lengthPrefixed(maxPayloadBytes)
                reader.requireFullyConsumed()
                try {
                    if (status == ProtocolDeliveryStatus.ACKNOWLEDGED && payload.isNotEmpty()) {
                        throw ProtocolError.StorageError()
                    }
                    StoredProtocolDelivery(status, digest, payload.takeIf { status == ProtocolDeliveryStatus.PENDING })
                } finally {
                    digest.fill(0)
                    payload.fill(0)
                }
            }
        } finally {
            plaintext.fill(0)
        }
    }

    fun write(tx: BlobTransaction, peer: PeerAddress, messageId: String, delivery: StoredProtocolDelivery) {
        ProtocolDeliveryIds.validate(messageId)
        val digest = delivery.requestDigest
        val payload = delivery.payload
        try {
            require(payload == null || payload.size <= maxPayloadBytes) { "delivery payload exceeds configured packet limit" }
            val key = StoreKeys.delivery(peer, messageId)
            val writer = BinaryWriter(2 + digest.size + 4 + (payload?.size ?: 0))
            try {
                writer.u8(RECORD_VERSION)
                writer.u8(if (delivery.status == ProtocolDeliveryStatus.PENDING) PENDING else ACKNOWLEDGED)
                writer.bytes(digest)
                writer.lengthPrefixed(payload ?: ByteArray(0))
                val plaintext = writer.toByteArray()
                try {
                    tx.put(table, key, protector.sealTo(table, key, plaintext))
                } finally {
                    plaintext.fill(0)
                }
            } finally {
                writer.wipe()
            }
        } finally {
            digest.fill(0)
            payload?.fill(0)
        }
    }

    fun delete(tx: BlobTransaction, peer: PeerAddress, messageId: String) {
        ProtocolDeliveryIds.validate(messageId)
        tx.delete(table, StoreKeys.delivery(peer, messageId))
    }

    private companion object {
        const val RECORD_VERSION = 1
        const val PENDING = 0
        const val ACKNOWLEDGED = 1
    }
}
