@file:OptIn(ExperimentalWasmJsInterop::class)

package org.mette.storage.idb

import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny

internal external interface Uint8Array : JsAny {
    val length: Int
}
