package org.mette.protocol.application

import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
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
        val transactions = context.transactions()
        val digest = ledger.requestDigest(plaintext, appContext)
        try {
            val local = context.identities.getLocalAddress()
            return context.withPeerLock(peer) {
                transactions.transaction { tx ->
                    tx.outbox.load(peer, messageId)?.let { storedDeliveryPayload(it, digest) }
                }?.let { return@withPeerLock it }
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
            return context.transactions().transaction { tx ->
                // повторение, което е изпреварило тази заявка, вече е записало каноничния шифротекст
                tx.outbox.load(peer, delivery.messageId)?.let { return@transaction storedDeliveryPayload(it, delivery.requestDigest) }
                tx.saveSession(peer, record)
                tx.outbox.storePending(peer, delivery, bytes)
                bytes
            }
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
            identity.keys.signing.publicKey, identity.keys.dh.publicKey, identity.certificate, pending.ephemeralKey,
            pending.signedPreKeyId, pending.oneTimePreKeyId, pending.signature, packet,
            pending.oneTimeMlKemPreKeyId, pending.oneTimeMlKemCiphertext,
        ).encode()
    }
}
