package org.mette.protocol.application

import org.mette.protocol.BinaryWriter
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolDeliveryIds
import org.mette.protocol.ProtocolDeliveryStatus
import org.mette.protocol.ProtocolError
import org.mette.protocol.StoredProtocolDelivery

/** Идемпотентна заявка за inbox/outbox: ID на приложното съобщение и SHA-512 на payload + appContext. */
internal class DeliveryRequest(val messageId: String, val requestDigest: ByteArray)

/**
 * Трайни inbox/outbox записи: потвърждаване, четене и забравяне по ID, плюс правилата за повторна заявка с
 * вече използвано ID.
 */
internal class DeliveryLedger(private val context: EngineContext) {
    suspend fun acknowledgeOutgoing(peer: PeerAddress, messageId: String) {
        ProtocolDeliveryIds.validate(messageId)
        context.deliveryStore().acknowledgeOutgoing(peer, messageId)
    }

    suspend fun loadOutgoing(peer: PeerAddress, messageId: String): StoredProtocolDelivery? {
        ProtocolDeliveryIds.validate(messageId)
        return context.deliveryStore().loadOutgoing(peer, messageId)
    }

    suspend fun forgetAcknowledgedOutgoing(peer: PeerAddress, messageId: String) {
        ProtocolDeliveryIds.validate(messageId)
        context.deliveryStore().forgetAcknowledgedOutgoing(peer, messageId)
    }

    suspend fun acknowledgeIncoming(peer: PeerAddress, messageId: String) {
        ProtocolDeliveryIds.validate(messageId)
        context.deliveryStore().acknowledgeIncoming(peer, messageId)
    }

    suspend fun loadIncoming(peer: PeerAddress, messageId: String): StoredProtocolDelivery? {
        ProtocolDeliveryIds.validate(messageId)
        return context.deliveryStore().loadIncoming(peer, messageId)
    }

    suspend fun forgetAcknowledgedIncoming(peer: PeerAddress, messageId: String) {
        ProtocolDeliveryIds.validate(messageId)
        context.deliveryStore().forgetAcknowledgedIncoming(peer, messageId)
    }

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

    /** Payload на вече записана доставка; друга заявка със същото ID или потвърдена доставка е грешка. */
    fun storedPayload(delivery: StoredProtocolDelivery, requestDigest: ByteArray): ByteArray {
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
}
