@file:OptIn(ExperimentalWasmJsInterop::class)

package org.mette.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

internal val sodium: SodiumApi get() = default

internal const val SODIUM_KEY_SIZE = 32
