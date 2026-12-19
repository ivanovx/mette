package org.mette.protocol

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
