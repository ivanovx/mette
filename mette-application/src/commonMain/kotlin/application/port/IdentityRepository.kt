package org.mette.protocol.application.port

import org.mette.protocol.PeerAddress
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.trust.TrustDecision

/**
 * Хранилище за идентичности. Доверието е по потребител ([userId]) и е върху ключа на акаунта ([AccountPublicKey]),
 * не върху ключовете на устройствата. [evaluateTrust] не променя състояние; запис става само чрез [recordIdentity],
 * след успешен handshake или изрично приемане. За собствения потребител ключът на акаунта е този от
 * сертификата на устройството.
 */
public interface IdentityRepository {
    /** Адресът на ТОВА устройство (userId е общ за устройствата на потребителя). */
    public suspend fun getLocalAddress(): PeerAddress

    /** Ключовете на ТОВА устройство, сертификатът му и (на одобрени устройства) ключът на акаунта. */
    public suspend fun getLocalIdentity(): DeviceIdentity

    /** Различен за всяко устройство. */
    public suspend fun getRegistrationId(): Int

    public suspend fun evaluateTrust(userId: String, account: AccountPublicKey): TrustDecision

    /** Не може да презапише идентичността на собствения акаунт ([IllegalArgumentException]). */
    public suspend fun recordIdentity(userId: String, account: AccountPublicKey)

    /**
     * Atomically checks trust and records an accepted identity. Implementations must serialize this by userId;
     * a caller-side evaluate-then-record sequence is not sufficient for concurrent device handshakes.
     */
    public suspend fun recordIdentityIfAccepted(
        userId: String,
        account: AccountPublicKey,
        allowChangedIdentity: Boolean,
    ): TrustDecision

    public suspend fun getRemoteIdentity(userId: String): AccountPublicKey?
}
