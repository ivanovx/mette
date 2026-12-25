package org.mette.protocol.storage

import org.mette.protocol.application.port.DeviceDirectory
import org.mette.protocol.domain.account.DeviceInfo

public class PersistentDeviceDirectory internal constructor(
    private val blobs: BlobStore,
    protector: AtRestProtector,
) : DeviceDirectory {
    private val table = SealedTable(protector, Tables.DEVICES)

    override suspend fun getDevices(userId: String): List<DeviceInfo>? =
        blobs.transaction { tx -> table.read(tx, StoreKeys.user(userId), StateCodec::decodeDevices) }

    override suspend fun setDevices(userId: String, devices: List<DeviceInfo>) {
        blobs.transaction { tx -> table.put(tx, StoreKeys.user(userId), StateCodec.encodeDevices(devices)) }
    }
}
