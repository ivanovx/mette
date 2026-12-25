package org.mette.protocol.storage.memory

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.application.port.IdentityRepository
import org.mette.protocol.application.port.VolatileProtocolState
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.trust.TrustDecision

public class InMemoryIdentityKeyStore(
    private val localAddress: PeerAddress,
    private val identity: DeviceIdentity,
    private val registrationId: Int,
) : IdentityRepository, VolatileProtocolState {
    private val mutex = Mutex()
    private val remote = HashMap<String, AccountPublicKey>()

    init {
        require(registrationId >= 0) { "registrationId must be non-negative" }
    }

    override suspend fun getLocalAddress(): PeerAddress = localAddress

    override suspend fun getLocalIdentity(): DeviceIdentity = identity

    override suspend fun getRegistrationId(): Int = registrationId

    override suspend fun evaluateTrust(userId: String, account: AccountPublicKey): TrustDecision =
        mutex.withLock { TrustDecision.of(knownAccount(userId), account) }

    override suspend fun recordIdentity(userId: String, account: AccountPublicKey) {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        mutex.withLock { remote[userId] = account }
    }

    override suspend fun recordIdentityIfAccepted(
        userId: String,
        account: AccountPublicKey,
        allowChangedIdentity: Boolean,
    ): TrustDecision {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        return mutex.withLock {
            val decision = TrustDecision.of(remote[userId], account)
            if (decision == TrustDecision.UNTRUSTED_CHANGED_KEY && !allowChangedIdentity) {
                throw ProtocolError.UntrustedIdentity()
            }
            if (decision != TrustDecision.TRUSTED) remote[userId] = account
            decision
        }
    }

    override suspend fun getRemoteIdentity(userId: String): AccountPublicKey? =
        mutex.withLock { knownAccount(userId) }

    private fun knownAccount(userId: String): AccountPublicKey? =
        if (userId == localAddress.userId) identity.accountKey else remote[userId]
}
