@file:OptIn(ExperimentalWasmJsInterop::class)

package org.mette.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import org.mette.crypto.HmacSha256

/** HMAC-SHA256 (RFC 2104) през поточния API на libsodium, който приема ключ с произволна дължина. */
internal class SodiumHmacSha256 : HmacSha256 {
    override fun mac(key: ByteArray, data: ByteArray): ByteArray = withKey(key) { mac -> mac(data) }

    override fun <R> withKey(key: ByteArray, block: (mac: (ByteArray) -> ByteArray) -> R): R =
        key.useJs { keyJs ->
            block { data ->
                data.useJs { dataJs ->
                    val state = sodium.crypto_auth_hmacsha256_init(keyJs)
                    sodium.crypto_auth_hmacsha256_update(state, dataJs)
                    sodium.crypto_auth_hmacsha256_final(state).takeBytes()
                }
            }
        }
}
