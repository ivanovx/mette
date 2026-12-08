@file:OptIn(ExperimentalWasmJsInterop::class)

package org.mette.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import org.mette.crypto.Sha512

internal class SodiumSha512 : Sha512 {
    override fun digest(data: ByteArray): ByteArray =
        sodium.crypto_hash_sha512(data.toUint8Array()).toByteArrayCopy()
}
