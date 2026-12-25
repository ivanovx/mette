package org.mette.protocol.application

import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.application.port.TransactionalDeliverySessionStore
import org.mette.protocol.domain.session.PairwiseContext
import org.mette.protocol.domain.session.SessionState
import org.mette.protocol.domain.session.WirePacket
import org.mette.protocol.wire.PreKeyMessage
import org.mette.protocol.wire.encode

/**
 * Шифроване към едно устройство. Напредналото състояние се записва ПРЕДИ шифрованото съобщение да бъде върнато:
 * срив може да изгуби номер, но никога не повтаря ключ.
 */
internal class SendMessage(private val context: EngineContext, private val ledger: DeliveryLedger) {
    suspend fun encrypt(peer: PeerAddress, plaintext: ByteArray, appContext: ByteArray): ByteArray {
        val local = context.identities.getLocalAddress()
        return context.withPeerLock(peer) {
            encryptLocked(local, peer, plaintext, appContext)
        }
    }

    /**
     * Шифрова веднъж за траен outbox. Същото peer/ID и plaintext връща записания шифротекст, без да мести ratchet-а;
     * същото ID с друг plaintext е грешка.
     */
    suspend fun encryptForOutbox(
        peer: PeerAddress,
        messageId: String,
        plaintext: ByteArray,
        appContext: ByteArray,
    ): ByteArray {
        ProtocolDeliveryIds.validate(messageId)
        val deliveryStore = context.sessions as? TransactionalDeliverySessionStore
            ?: throw ProtocolError.AtomicStorageRequired()
        val digest = ledger.requestDigest(plaintext, appContext)
        try {
            val local = context.identities.getLocalAddress()
            return context.withPeerLock(peer) {
                deliveryStore.loadOutgoing(peer, messageId)?.let { existing ->
                    return@withPeerLock ledger.storedPayload(existing, digest)
                }
                encryptLocked(local, peer, plaintext, appContext, DeliveryRequest(messageId, digest))
            }
        } finally {
            digest.fill(0)
        }
    }

    private suspend fun encryptLocked(
        local: PeerAddress,
        peer: PeerAddress,
        plaintext: ByteArray,
        appContext: ByteArray,
        delivery: DeliveryRequest? = null,
    ): ByteArray {
        val record = context.sessions.load(peer) ?: throw ProtocolError.SessionNotFound()
        try {
            val work = record.current // record е наше частно копие — мутираме на място
            val pairwise = PairwiseContext(local, peer, work.localIdentityDhKey, work.remoteIdentityDhKey)
            val packet = context.ratchet.encrypt(work, plaintext, pairwise, appContext)
            val bytes = outgoing(local, work, packet)
            if (delivery == null) {
                context.sessions.saveAtomic(peer, record)
                return bytes
            }
            return context.deliveryStore().commitOutgoing(peer, record, delivery.messageId, delivery.requestDigest, bytes)
        } finally {
            record.close()
        }
    }

    /** Докато отсрещната страна не е отговорила, всяко съобщение носи handshake-а като [PreKeyMessage]. */
    private suspend fun outgoing(local: PeerAddress, work: SessionState, packet: WirePacket): ByteArray {
        val pending = work.pending ?: return packet.encode()
        val identity = context.identities.getLocalIdentity()
        return PreKeyMessage(
            pending.handshakeVersion, context.suite.suiteId, local, pending.registrationId,
            identity.signing.publicKey, identity.dh.publicKey, pending.ephemeralKey,
            pending.signedPreKeyId, pending.oneTimePreKeyId, pending.signature, packet,
            pending.oneTimeMlKemPreKeyId, pending.oneTimeMlKemCiphertext,
        ).encode()
    }
}
