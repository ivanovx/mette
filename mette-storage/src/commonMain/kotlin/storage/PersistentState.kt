package org.mette.protocol.storage

import org.mette.protocol.ProtocolLimits
import org.mette.protocol.application.port.Clock

/**
 * Всичко постоянно на едно място. Използвай същия [BlobStore] и за
 * [PersistentIdentityKeyStore.open] (със същия [AtRestProtector]): [unitOfWork] обхваща идентичностите само тогава,
 * а engine-ът отказва записи, ако някое от репозиторитата му е извън [unitOfWork].
 * [clock] е СТЕНЕН часовник (TTL трябва да оцелява при рестарт).
 */
public class PersistentState(
    blobs: BlobStore,
    protector: AtRestProtector,
    limits: ProtocolLimits = ProtocolLimits.DEFAULT,
    clock: Clock,
) {
    private val table = SkippedKeyTable(protector, limits.maxCachedSkippedKeys, limits.skippedKeyTtlMillis, clock)

    public val sessions: PersistentSessionStore = PersistentSessionStore(blobs, protector, table)
    public val skippedKeys: PersistentSkippedKeyCache = PersistentSkippedKeyCache(blobs, table)
    public val preKeys: PersistentPreKeyStore = PersistentPreKeyStore(blobs, protector)
    public val devices: PersistentDeviceDirectory = PersistentDeviceDirectory(blobs, protector)

    /** Подай го на [org.mette.protocol.ProtocolEngine]: записите, които трябва да са атомарни, минават през него. */
    public val unitOfWork: PersistentUnitOfWork = PersistentUnitOfWork(
        blobs, protector, sessions, skippedKeys, table, preKeys, devices, deliveryPayloadLimit(limits.maxPacketBytes),
    )

    private companion object {
        fun deliveryPayloadLimit(maxPacketBytes: Int): Int =
            (maxPacketBytes.toLong() + 4_096).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }
}
