package org.mette.protocol.domain.account

import org.mette.protocol.PeerAddress

/**
 * Резултат за новото устройство: адресът му и идентичността му — собствените ключове, генерирани на устройството, и
 * сертификатът от акаунта. Ключът на акаунта не идва на новото устройство ([DeviceIdentity.account] е `null`).
 * Собствеността върху [identity] минава към извикващия (обикновено към `PersistentIdentityKeyStore.open`).
 */
public class ProvisionedIdentity(
    public val address: PeerAddress,
    public val identity: DeviceIdentity,
)
