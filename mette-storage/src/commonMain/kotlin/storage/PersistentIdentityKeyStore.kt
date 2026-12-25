package org.mette.protocol.storage

import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.application.port.IdentityRepository
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.trust.TrustDecision

/**
 * Постоянен стор за идентичности. Локалната идентичност (адрес, registrationId, ключове на устройството, сертификат и
 * евентуално ключът на акаунта) се създава при първото [open] и после се чете; доверените ключове на акаунти на
 * други потребители са по потребител.
 */
public class PersistentIdentityKeyStore private constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
    private val localAddress: PeerAddress,
    private val identity: DeviceIdentity,
    private val registrationId: Int,
) : IdentityRepository, AutoCloseable {
    private val remote = SealedTable(protector, Tables.REMOTE_IDENTITIES)

    override suspend fun getLocalAddress(): PeerAddress = localAddress

    override suspend fun getLocalIdentity(): DeviceIdentity = identity

    override suspend fun getRegistrationId(): Int = registrationId

    override suspend fun evaluateTrust(userId: String, account: AccountPublicKey): TrustDecision =
        TrustDecision.of(getRemoteIdentity(userId), account)

    override suspend fun recordIdentity(userId: String, account: AccountPublicKey) {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        blobs.transaction { tx ->
            recordIdentity(tx, userId, account)
        }
    }

    override suspend fun recordIdentityIfAccepted(
        userId: String,
        account: AccountPublicKey,
        allowChangedIdentity: Boolean,
    ): TrustDecision {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        return blobs.transaction { tx ->
            val decision = TrustDecision.of(readRemoteIdentity(tx, userId), account)
            if (decision == TrustDecision.UNTRUSTED_CHANGED_KEY && !allowChangedIdentity) {
                throw ProtocolError.UntrustedIdentity()
            }
            if (decision != TrustDecision.TRUSTED) recordIdentity(tx, userId, account)
            decision
        }
    }

    override suspend fun getRemoteIdentity(userId: String): AccountPublicKey? {
        if (userId == localAddress.userId) return identity.accountKey
        return blobs.transaction { tx -> readRemoteIdentity(tx, userId) }
    }

    internal fun sharesStorage(store: BlobStore, protector: AtRestProtector): Boolean =
        blobs === store && this.protector === protector

    private fun recordIdentity(tx: BlobTransaction, userId: String, account: AccountPublicKey) {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        remote.put(tx, StoreKeys.user(userId), StateCodec.encodeRemoteIdentity(account))
    }

    private fun readRemoteIdentity(tx: BlobTransaction, userId: String): AccountPublicKey? =
        remote.read(tx, StoreKeys.user(userId), StateCodec::decodeRemoteIdentity)

    override fun close(): Unit = identity.close()

    public companion object {
        private const val LOCAL_KEY = "local"

        /**
         * Отваря стора или го създава: при първо извикване записва [newIdentity] и [newRegistrationId]; после
         * връща записаните (аргументите се игнорират). Адресът трябва да съвпада със записания.
         * За ново свързано устройство подай `newIdentity = { provisioned.createDeviceIdentity(suite) }`.
         */
        public suspend fun open(
            blobs: BlobStore,
            protector: AtRestProtector,
            localAddress: PeerAddress,
            newRegistrationId: Int,
            newIdentity: () -> DeviceIdentity,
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
