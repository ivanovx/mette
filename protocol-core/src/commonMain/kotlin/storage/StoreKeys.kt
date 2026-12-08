package org.mette.protocol.storage

import org.mette.protocol.PeerAddress

internal object StoreKeys {
    fun user(userId: String): String = userId.encodeToByteArray().toHexString()

    fun peer(peer: PeerAddress): String = "${user(peer.userId)}.${peer.deviceId}"

    fun delivery(address: PeerAddress, messageId: String): String =
        "${peer(address)}.${user(messageId)}"

    fun skipped(scope: String, keyId: ByteArray, counter: Long): String =
        "${skippedScopePrefix(scope)}${keyId.toHexString()}|$counter"

    fun skippedScopePrefix(scope: String): String = "${scope.encodeToByteArray().toHexString()}|"

    fun context(table: String, key: String): String = "$table|$key"
}
