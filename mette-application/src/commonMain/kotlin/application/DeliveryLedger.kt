package org.mette.protocol.application

import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.application.port.DeliveryRecords
import org.mette.protocol.application.port.ProtocolDeliveryStatus
import org.mette.protocol.application.port.ProtocolTransaction
import org.mette.protocol.application.port.StoredProtocolDelivery
import org.mette.protocol.codec.BinaryWriter

/** Идемпотентна заявка за inbox/outbox: ID на приложното съобщение и SHA-512 на payload + appContext. */
internal class DeliveryRequest(val messageId: String, val requestDigest: ByteArray)

/**
 * Трайни inbox/outbox записи: потвърждаване, четене и забравяне по ID, плюс правилата за повторна заявка с
 * вече използвано ID. Всяка операция е една транзакция на [org.mette.protocol.application.port.UnitOfWork].
 */
internal class DeliveryLedger(private val context: EngineContext) {
    suspend fun acknowledgeOutgoing(peer: PeerAddress, messageId: String): Unit =
        acknowledge(peer, messageId) { it.outbox }

    suspend fun loadOutgoing(peer: PeerAddress, messageId: String): StoredProtocolDelivery? =
        load(peer, messageId) { it.outbox }

    suspend fun forgetAcknowledgedOutgoing(peer: PeerAddress, messageId: String): Unit =
        forgetAcknowledged(peer, messageId) { it.outbox }

    suspend fun acknowledgeIncoming(peer: PeerAddress, messageId: String): Unit =
        acknowledge(peer, messageId) { it.inbox }

    suspend fun loadIncoming(peer: PeerAddress, messageId: String): StoredProtocolDelivery? =
        load(peer, messageId) { it.inbox }

    suspend fun forgetAcknowledgedIncoming(peer: PeerAddress, messageId: String): Unit =
        forgetAcknowledged(peer, messageId) { it.inbox }

    fun requestDigest(payload: ByteArray, appContext: ByteArray): ByteArray {
        val writer = BinaryWriter(8 + payload.size + appContext.size)
        try {
            writer.lengthPrefixed(payload)
            writer.lengthPrefixed(appContext)
            val encoded = writer.toByteArray()
            return try {
                context.suite.sha512.digest(encoded)
            } finally {
                encoded.fill(0)
            }
        } finally {
            writer.wipe()
        }
    }

    private suspend fun load(
        peer: PeerAddress,
        messageId: String,
        box: (ProtocolTransaction) -> DeliveryRecords,
    ): StoredProtocolDelivery? {
        ProtocolDeliveryIds.validate(messageId)
        return context.transactions().transaction { tx -> box(tx).load(peer, messageId) }
    }

    /** Маха payload-а, но пази digest-а като надгробен запис: повторение със същото ID не мести ratchet-а пак. */
    private suspend fun acknowledge(
        peer: PeerAddress,
        messageId: String,
        box: (ProtocolTransaction) -> DeliveryRecords,
    ) {
        ProtocolDeliveryIds.validate(messageId)
        context.transactions().transaction { tx ->
            val records = box(tx)
            val current = records.load(peer, messageId) ?: throw ProtocolError.DeliveryNotFound()
            try {
                if (current.status == ProtocolDeliveryStatus.PENDING) {
                    val digest = current.requestDigest
                    val acknowledged = try {
                        StoredProtocolDelivery(ProtocolDeliveryStatus.ACKNOWLEDGED, digest, null)
                    } finally {
                        digest.fill(0)
                    }
                    try {
                        records.store(peer, messageId, acknowledged)
                    } finally {
                        acknowledged.wipe()
                    }
                }
            } finally {
                current.wipe()
            }
        }
    }

    private suspend fun forgetAcknowledged(
        peer: PeerAddress,
        messageId: String,
        box: (ProtocolTransaction) -> DeliveryRecords,
    ) {
        ProtocolDeliveryIds.validate(messageId)
        context.transactions().transaction { tx ->
            val records = box(tx)
            val current = records.load(peer, messageId) ?: throw ProtocolError.DeliveryNotFound()
            try {
                if (current.status != ProtocolDeliveryStatus.ACKNOWLEDGED) throw ProtocolError.DeliveryPending()
                records.delete(peer, messageId)
            } finally {
                current.wipe()
            }
        }
    }
}

/**
 * Payload на вече записана доставка; друга заявка със същото ID или потвърдена доставка е грешка.
 * Винаги занулява [delivery].
 */
internal fun storedDeliveryPayload(delivery: StoredProtocolDelivery, requestDigest: ByteArray): ByteArray {
    try {
        val storedDigest = delivery.requestDigest
        try {
            if (!storedDigest.contentEquals(requestDigest)) throw ProtocolError.DeliveryIdConflict()
        } finally {
            storedDigest.fill(0)
        }
        if (delivery.status == ProtocolDeliveryStatus.ACKNOWLEDGED) {
            throw ProtocolError.DeliveryAlreadyAcknowledged()
        }
        return delivery.payload ?: throw ProtocolError.StorageError()
    } finally {
        delivery.wipe()
    }
}

/** Записва нова чакаща доставка; [payload] и [requestDigest] остават на извикващия. */
internal fun DeliveryRecords.storePending(
    peer: PeerAddress,
    request: DeliveryRequest,
    payload: ByteArray,
) {
    val entry = StoredProtocolDelivery(ProtocolDeliveryStatus.PENDING, request.requestDigest, payload)
    try {
        store(peer, request.messageId, entry)
    } finally {
        entry.wipe()
    }
}

/**
 * Ако [request] вече е записан, проверява, че е същата заявка, и връща `true`; новата стъпка не се записва.
 * Payload-ът на записа не е нужен (извикващият вече го има) и се занулява.
 */
internal fun DeliveryRecords.isRepeated(peer: PeerAddress, request: DeliveryRequest): Boolean {
    val existing = load(peer, request.messageId) ?: return false
    storedDeliveryPayload(existing, request.requestDigest).fill(0)
    return true
}
