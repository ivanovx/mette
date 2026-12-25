package org.mette.protocol.storage

import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.application.port.IdentityRepository
import org.mette.protocol.domain.account.IdentityKeyPair
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.trust.TrustDecision

/**
 * Постоянен стор за идентичности. Локалната идентичност (адрес, registrationId, ключове) се създава при първото
 * [open] и после се чете; доверените отдалечени идентичности са по потребител.
 */
public class PersistentIdentityKeyStore private constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
    private val localAddress: PeerAddress,
    private val identity: IdentityKeyPair,
    private val registrationId: Int,
) : IdentityRepository, AutoCloseable {
    private val remote = SealedTable(protector, Tables.REMOTE_IDENTITIES)

    override suspend fun getLocalAddress(): PeerAddress = localAddress

    override suspend fun getLocalIdentity(): IdentityKeyPair = identity

    override suspend fun getRegistrationId(): Int = registrationId

    override suspend fun evaluateTrust(userId: String, identity: IdentityPublicKeys): TrustDecision {
        val known = getRemoteIdentity(userId)
        return when {
            known == null -> TrustDecision.FIRST_USE
            known == identity -> TrustDecision.TRUSTED
            else -> TrustDecision.UNTRUSTED_CHANGED_KEY
        }
    }

    override suspend fun recordIdentity(userId: String, identity: IdentityPublicKeys) {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        blobs.transaction { tx ->
            recordIdentity(tx, userId, identity)
        }
    }

    override suspend fun recordIdentityIfAccepted(
        userId: String,
        identity: IdentityPublicKeys,
        allowChangedIdentity: Boolean,
    ): TrustDecision {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        return blobs.transaction { tx ->
            val decision = evaluateTrust(tx, userId, identity)
            if (decision == TrustDecision.UNTRUSTED_CHANGED_KEY && !allowChangedIdentity) {
                throw ProtocolError.UntrustedIdentity()
            }
            if (decision != TrustDecision.TRUSTED) recordIdentity(tx, userId, identity)
            decision
        }
    }

    override suspend fun getRemoteIdentity(userId: String): IdentityPublicKeys? {
        if (userId == localAddress.userId) return identity.publicKeys
        return blobs.transaction { tx -> readRemoteIdentity(tx, userId) }
    }

    internal fun sharesStorage(store: BlobStore, protector: AtRestProtector): Boolean =
        blobs === store && this.protector === protector

    private fun evaluateTrust(
        tx: BlobTransaction,
        userId: String,
        remoteIdentity: IdentityPublicKeys,
    ): TrustDecision {
        val known = if (userId == localAddress.userId) identity.publicKeys else readRemoteIdentity(tx, userId)
        return when {
            known == null -> TrustDecision.FIRST_USE
            known == remoteIdentity -> TrustDecision.TRUSTED
            else -> TrustDecision.UNTRUSTED_CHANGED_KEY
        }
    }

    private fun recordIdentity(tx: BlobTransaction, userId: String, remoteIdentity: IdentityPublicKeys) {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        remote.put(tx, StoreKeys.user(userId), StateCodec.encodeRemoteIdentity(remoteIdentity))
    }

    private fun readRemoteIdentity(tx: BlobTransaction, userId: String): IdentityPublicKeys? =
        remote.read(tx, StoreKeys.user(userId), StateCodec::decodeRemoteIdentity)

    override fun close(): Unit = identity.close()

    public companion object {
        private const val LOCAL_KEY = "local"

        /**
         * Отваря стора или го създава: при първо извикване записва [newIdentity] и [newRegistrationId]; после
         * връща записаните (аргументите се игнорират). Адресът трябва да съвпада със записания.
         * За ново свързано устройство подай `newIdentity = { provisioned.identity }`.
         */
        public suspend fun open(
            blobs: BlobStore,
            protector: AtRestProtector,
            localAddress: PeerAddress,
            newRegistrationId: Int,
            newIdentity: () -> IdentityKeyPair,
        ): PersistentIdentityKeyStore {
            require(newRegistrationId >= 0) { "registrationId must be non-negative" }
            val table = SealedTable(protector, Tables.IDENTITY)
            val local = blobs.transaction { tx ->
                table.read(tx, LOCAL_KEY, StateCodec::decodeLocalIdentity)
                    ?: StateCodec.LocalIdentity(localAddress, newRegistrationId, newIdentity()).also {
                        table.put(tx, LOCAL_KEY, StateCodec.encodeLocalIdentity(it.address, it.registrationId, it.identity))
                    }
            }
            if (local.address != localAddress) {
                local.identity.close()
                throw ProtocolError.StorageError()
            }
            return PersistentIdentityKeyStore(blobs, protector, localAddress, local.identity, local.registrationId)
        }
    }
}
