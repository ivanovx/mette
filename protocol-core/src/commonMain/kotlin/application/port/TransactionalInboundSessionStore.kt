package org.mette.protocol.application.port

import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.handshake.HandshakeKeys
import org.mette.protocol.domain.session.SessionRecord
import org.mette.protocol.domain.session.SkippedKeyPut
import org.mette.protocol.domain.trust.TrustDecision

/**
 * Atomic commit for a newly accepted prekey message. Implementations must commit the ratchet record,
 * skipped keys, one-time prekey consumption, and accepted remote identity in one durable transaction.
 * When [HandshakeKeys.needsReplayRecord] is set nothing is consumed, so the same transaction must remember
 * [HandshakeKeys.baseKey] for as long as the signed prekey exists and fail with [ProtocolError.ReplayDetected] on a repeat.
 */
public interface TransactionalInboundSessionStore : TransactionalSessionStore {
    public suspend fun commitInbound(
        peer: PeerAddress,
        record: SessionRecord,
        skippedKeys: List<SkippedKeyPut>,
        preKeys: PreKeyStore,
        handshake: HandshakeKeys,
        identities: IdentityKeyStore,
        remoteUserId: String,
        remoteIdentity: IdentityPublicKeys,
        allowChangedIdentity: Boolean,
        deliveryMessageId: String? = null,
        deliveryRequestDigest: ByteArray? = null,
        deliveryPlaintext: ByteArray? = null,
    ): TrustDecision
}
