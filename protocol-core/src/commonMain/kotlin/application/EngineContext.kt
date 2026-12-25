package org.mette.protocol.application

import org.mette.crypto.CryptoSuite
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolEngine
import org.mette.protocol.ProtocolError
import org.mette.protocol.ProtocolLimits
import org.mette.protocol.application.port.IdentityKeyStore
import org.mette.protocol.application.port.PreKeyStore
import org.mette.protocol.application.port.SessionLockManager
import org.mette.protocol.application.port.SessionStore
import org.mette.protocol.application.port.SkippedKeyCache
import org.mette.protocol.application.port.TransactionalDeliverySessionStore
import org.mette.protocol.domain.handshake.PqXdh
import org.mette.protocol.domain.handshake.X3dh
import org.mette.protocol.domain.session.SessionRatchetService
import org.mette.protocol.domain.trust.BundlePolicy
import org.mette.protocol.domain.trust.IdentityChangeRules

/**
 * Портовете и домейн услугите, общи за use case-ите. Един екземпляр на [org.mette.protocol.ProtocolEngine]; не пази
 * състояние между операции.
 */
internal class EngineContext(
    val suite: CryptoSuite,
    val identities: IdentityKeyStore,
    val preKeys: PreKeyStore,
    val sessions: SessionStore,
    val skippedKeys: SkippedKeyCache,
    val nowMillis: () -> Long,
    val locks: SessionLockManager,
    val limits: ProtocolLimits,
    val bundlePolicy: BundlePolicy,
) {
    val ratchet: SessionRatchetService = SessionRatchetService(suite, skippedKeys, limits)
    val x3dh: X3dh = X3dh(suite)
    val pqXdh: PqXdh = PqXdh(suite, x3dh)
    val identityChanges: IdentityChangeRules = IdentityChangeRules(bundlePolicy.identityChangePolicy)

    /** Сериализира операциите по едно устройство на peer. */
    suspend fun <T> withPeerLock(peer: PeerAddress, block: suspend () -> T): T =
        locks.withSessionLock(lockKey(peer), limits.lockTimeoutMillis, block)

    suspend fun <T> withLock(key: String, block: suspend () -> T): T =
        locks.withSessionLock(key, limits.lockTimeoutMillis, block)

    fun deliveryStore(): TransactionalDeliverySessionStore =
        sessions as? TransactionalDeliverySessionStore ?: throw ProtocolError.AtomicStorageRequired()

    private fun lockKey(peer: PeerAddress): String = "session:$peer"
}
