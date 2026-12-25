package org.mette.protocol.application

import org.mette.crypto.CryptoSuite
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.ProtocolLimits
import org.mette.protocol.application.port.Clock
import org.mette.protocol.application.port.IdentityRepository
import org.mette.protocol.application.port.LockManager
import org.mette.protocol.application.port.PreKeyRepository
import org.mette.protocol.application.port.SessionRepository
import org.mette.protocol.application.port.SkippedKeyCache
import org.mette.protocol.application.port.UnitOfWork
import org.mette.protocol.application.port.VolatilePreKeyRepository
import org.mette.protocol.application.port.VolatileProtocolState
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
    val identities: IdentityRepository,
    val preKeys: PreKeyRepository,
    val sessions: SessionRepository,
    val skippedKeys: SkippedKeyCache,
    val clock: Clock,
    val locks: LockManager,
    val limits: ProtocolLimits,
    val bundlePolicy: BundlePolicy,
    private val unitOfWork: UnitOfWork?,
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

    /**
     * Сесиите и пропуснатите ключове са само в паметта и няма [UnitOfWork]: срив губи всичко, затова записите вървят
     * поотделно. Трайни стореве без обща транзакция не минават тази проверка.
     */
    val volatileSessions: Boolean = unitOfWork == null &&
        sessions is VolatileProtocolState &&
        skippedKeys is VolatileProtocolState

    /** Като [volatileSessions], но и prekey-ите и доверието: нужно, за да се приеме нова сесия без транзакция. */
    val volatile: Boolean = volatileSessions &&
        preKeys is VolatilePreKeyRepository &&
        identities is VolatileProtocolState

    private val managesAll: Boolean by lazy {
        val uow = unitOfWork ?: return@lazy false
        listOf(sessions, skippedKeys, preKeys, identities).all { uow.manages(it) }
    }

    /** Транзакцията за всичко, което трябва да оцелее при срив; без обща транзакция операцията се отказва. */
    fun transactions(): UnitOfWork {
        val uow = unitOfWork
        if (uow == null || !managesAll) throw ProtocolError.AtomicStorageRequired()
        return uow
    }

    private fun lockKey(peer: PeerAddress): String = "session:$peer"
}
