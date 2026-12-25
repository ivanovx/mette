package org.mette.protocol.storage

import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.PeerAddress

internal object StoreKeys {
    fun user(userId: String): String = userId.encodeToByteArray().toHexString()

    fun peer(peer: PeerAddress): String = "${user(peer.userId)}.${peer.deviceId}"

    fun delivery(address: PeerAddress, messageId: String): String =
        "${peer(address)}.${user(messageId)}"

    fun skipped(scope: String, keyId: ByteArray, counter: Long): String =
        "${skippedScopePrefix(scope)}${keyId.toHexString()}|$counter"

    fun skippedScopePrefix(scope: String): String = "${scope.encodeToByteArray().toHexString()}|"

    /** Обхватът на ключ от [skipped]. */
    fun skippedScope(key: String): String = key.substringBefore('|')

    fun handshake(signedPreKeyId: Int, baseKey: PublicKeyBytes): String =
        "${handshakePrefix(signedPreKeyId)}${baseKey.copyBytes().toHexString()}"

    fun handshakePrefix(signedPreKeyId: Int): String = "$signedPreKeyId|"

    fun context(table: String, key: String): String = "$table|$key"
}
