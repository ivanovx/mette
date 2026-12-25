package org.mette.protocol.application

import org.mette.crypto.ProtocolVersion
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.ReceivedMessage
import org.mette.protocol.application.port.TransactionalDeliverySessionStore
import org.mette.protocol.domain.session.SessionRecord
import org.mette.protocol.domain.session.WirePacket
import org.mette.protocol.wire.InboundPacket
import org.mette.protocol.wire.PreKeyMessage
import org.mette.protocol.wire.decode

/**
 * Приема обикновено съобщение или [PreKeyMessage]. **Authenticate before commit:** всичко се смята върху копие и се
 * записва едва след успешен AEAD; подправен пакет не променя нищо.
 */
internal class ReceiveMessage(
    private val context: EngineContext,
    private val ledger: DeliveryLedger,
    private val unitOfWork: SessionUnitOfWork,
    private val acceptPreKey: AcceptPreKeyMessage,
) {
    suspend fun decrypt(from: PeerAddress, packet: ByteArray, appContext: ByteArray): ByteArray =
        when (val inbound = InboundPacket.decode(packet, context.limits)) {
            is InboundPacket.Message -> decryptMessage(from, inbound.packet, appContext)
            is InboundPacket.PreKey -> decryptPreKey(from, inbound.message, appContext).plaintext
        }

    suspend fun receive(from: PeerAddress, packet: ByteArray, appContext: ByteArray): ReceivedMessage =
        when (val inbound = InboundPacket.decode(packet, context.limits)) {
            is InboundPacket.Message -> ReceivedMessage(decryptMessage(from, inbound.packet, appContext), null)
            is InboundPacket.PreKey -> decryptPreKey(from, inbound.message, appContext, reportsTrust = true)
        }

    suspend fun decryptToInbox(
        from: PeerAddress,
        messageId: String,
        packet: ByteArray,
        appContext: ByteArray,
    ): ByteArray {
        ProtocolDeliveryIds.validate(messageId)
        val deliveryStore = context.sessions as? TransactionalDeliverySessionStore
            ?: throw ProtocolError.AtomicStorageRequired()
        val digest = ledger.requestDigest(packet, appContext)
        try {
            val delivery = DeliveryRequest(messageId, digest)
            return when (val inbound = InboundPacket.decode(packet, context.limits)) {
                is InboundPacket.Message -> decryptMessage(from, inbound.packet, appContext, delivery, deliveryStore)
                is InboundPacket.PreKey -> decryptPreKey(from, inbound.message, appContext, delivery, deliveryStore).plaintext
            }
        } finally {
            digest.fill(0)
        }
    }

    private suspend fun decryptMessage(
        from: PeerAddress,
        packet: WirePacket,
        appContext: ByteArray,
        delivery: DeliveryRequest? = null,
        deliveryStore: TransactionalDeliverySessionStore? = null,
    ): ByteArray {
        if (packet.suiteId != context.suite.suiteId) throw ProtocolError.MalformedPacket()
        val local = context.identities.getLocalAddress()
        return context.withPeerLock(from) {
            if (delivery != null) {
                val existing = checkNotNull(deliveryStore).loadIncoming(from, delivery.messageId)
                if (existing != null) return@withPeerLock ledger.storedPayload(existing, delivery.requestDigest)
            }
            val record = context.sessions.load(from) ?: throw ProtocolError.SessionNotFound()
            try {
                decryptAndCommit(local, from, record, packet, appContext, delivery)
            } finally {
                record.close()
            }
        }
    }

    private suspend fun decryptPreKey(
        from: PeerAddress,
        message: PreKeyMessage,
        appContext: ByteArray,
        delivery: DeliveryRequest? = null,
        deliveryStore: TransactionalDeliverySessionStore? = null,
        reportsTrust: Boolean = false,
    ): ReceivedMessage {
        if (message.suiteId != context.suite.suiteId) throw ProtocolError.MalformedPacket()
        if (message.sender != from) throw ProtocolError.HandshakeFailed()
        if (context.bundlePolicy.requirePostQuantum && message.version == ProtocolVersion.V1) {
            throw ProtocolError.PostQuantumUnavailable()
        }
        val local = context.identities.getLocalAddress()
        return context.withPeerLock(from) {
            if (delivery != null) {
                val existingDelivery = checkNotNull(deliveryStore).loadIncoming(from, delivery.messageId)
                if (existingDelivery != null) {
                    return@withPeerLock ReceivedMessage(ledger.storedPayload(existingDelivery, delivery.requestDigest), null)
                }
            }
            val existing = context.sessions.load(from)
            try {
                if (existing != null && existing.hasBaseKey(message.ephemeralKey)) {
                    // повторно доставено първо съобщение на вече установена сесия: обикновен път, без нов X3DH
                    ReceivedMessage(decryptAndCommit(local, from, existing, message.inner, appContext, delivery), null)
                } else {
                    acceptPreKey(local, from, existing, message, appContext, delivery, reportsTrust)
                }
            } finally {
                existing?.close()
            }
        }
    }

    /** Пробва текущата сесия, после архивираните; първата успешна се записва и става текуща. */
    private suspend fun decryptAndCommit(
        local: PeerAddress,
        from: PeerAddress,
        record: SessionRecord,
        packet: WirePacket,
        appContext: ByteArray,
        delivery: DeliveryRequest?,
    ): ByteArray {
        val candidates = listOf(record.current) + record.previous
        var firstError: ProtocolError? = null
        for ((index, candidate) in candidates.withIndex()) {
            val outcome = try {
                context.ratchet.decrypt(local, candidate, packet, appContext)
            } catch (e: ProtocolError) {
                if (firstError == null) firstError = e
                continue
            }
            try {
                unitOfWork.commit(from, record, index, candidate.sessionId, outcome, delivery)
                return outcome.plaintext
            } finally {
                outcome.close()
            }
        }
        throw checkNotNull(firstError)
    }
}
