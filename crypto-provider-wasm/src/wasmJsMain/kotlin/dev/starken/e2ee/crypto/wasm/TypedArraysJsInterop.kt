@file:JsModule("./typedArrays.mjs")
@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

internal external fun newUint8Array(length: Int): Uint8Array

internal external fun uint8ArrayValue(array: Uint8Array, index: Int): Byte

internal external fun setUint8ArrayValue(array: Uint8Array, index: Int, value: Byte)
