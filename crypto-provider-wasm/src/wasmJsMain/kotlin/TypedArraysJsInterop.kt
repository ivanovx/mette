@file:JsModule("./typedArrays.mjs")
@file:OptIn(ExperimentalWasmJsInterop::class)

package org.mette.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

internal external fun newUint8Array(length: Int): Uint8Array

internal external fun uint8ArrayValue(array: Uint8Array, index: Int): Byte

internal external fun setUint8ArrayValue(array: Uint8Array, index: Int, value: Byte)
internal external fun uint8ArrayWord(array: Uint8Array, offset: Int): Int
internal external fun setUint8ArrayWord(array: Uint8Array, offset: Int, word: Int)
internal external fun zeroUint8Array(array: Uint8Array)
