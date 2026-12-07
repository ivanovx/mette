@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.storage.idb

import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny

internal external interface Uint8Array : JsAny {
    val length: Int
}
