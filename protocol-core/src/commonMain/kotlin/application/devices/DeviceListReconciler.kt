package org.mette.protocol.application.devices

import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolEngine
import org.mette.protocol.ProtocolError
import org.mette.protocol.application.port.DeviceDirectory
import org.mette.protocol.application.port.SessionIndex
import org.mette.protocol.application.port.SessionStore
import org.mette.protocol.domain.account.DeviceDiff
import org.mette.protocol.domain.account.DeviceInfo
import org.mette.protocol.domain.account.diffDevices

/**
 * Прилага нов списък с устройства: валидира го, изчислява разликата, изтрива сесиите към премахнатите и
 * пререгистрираните устройства и накрая запазва списъка.
 *
 * Като [sessions] подай [ProtocolEngine]: той трие под заключването на сесията. Директно изтриване от [SessionStore]
 * може да се застъпи с текущо шифроване/дешифриране, което после да запише премахнатата сесия обратно.
 */
public class DeviceListReconciler(
    private val directory: DeviceDirectory,
    private val sessions: SessionIndex,
    private val maxDevices: Int = DEFAULT_MAX_DEVICES,
) {
    init {
        require(maxDevices >= 1)
        require(sessions !is SessionStore) { "pass the ProtocolEngine, not the raw SessionStore" }
    }

    public suspend fun reconcile(userId: String, fresh: List<DeviceInfo>): DeviceDiff {
        if (fresh.size > maxDevices) throw ProtocolError.InvalidDeviceList()
        if (fresh.map { it.deviceId }.toSet().size != fresh.size) throw ProtocolError.InvalidDeviceList()

        val diff = diffDevices(directory.getDevices(userId) ?: emptyList(), fresh)
        for (device in diff.removed) sessions.deleteSession(PeerAddress(userId, device.deviceId))
        for (device in diff.reregistered) sessions.deleteSession(PeerAddress(userId, device.deviceId))
        directory.setDevices(userId, fresh.sortedBy { it.deviceId })
        return diff
    }

    public companion object {
        public const val DEFAULT_MAX_DEVICES: Int = 32
    }
}
