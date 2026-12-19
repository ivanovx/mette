@file:OptIn(ExperimentalWasmJsInterop::class)

package org.mette.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

internal fun ByteArray.toUint8Array(): Uint8Array {
    val out = newUint8Array(size)
    val wordsEnd = size and 3.inv()
    for (i in 0 until wordsEnd step 4) {
        val word = (this[i].toInt() and 0xFF) or ((this[i + 1].toInt() and 0xFF) shl 8) or
            ((this[i + 2].toInt() and 0xFF) shl 16) or (this[i + 3].toInt() shl 24)
        setUint8ArrayWord(out, i, word)
    }
    for (i in wordsEnd until size) setUint8ArrayValue(out, i, this[i])
    return out
}

internal fun Uint8Array.toByteArrayCopy(): ByteArray {
    val out = ByteArray(length)
    val wordsEnd = out.size and 3.inv()
    for (i in 0 until wordsEnd step 4) {
        val word = uint8ArrayWord(this, i)
        out[i] = word.toByte()
        out[i + 1] = (word ushr 8).toByte()
        out[i + 2] = (word ushr 16).toByte()
        out[i + 3] = (word ushr 24).toByte()
    }
    for (i in wordsEnd until out.size) out[i] = uint8ArrayValue(this, i)
    return out
}

/** Копие на изход с таен материал; JS оригиналът се занулява. */
internal fun Uint8Array.takeBytes(): ByteArray =
    try {
        toByteArrayCopy()
    } finally {
        wipe()
    }

/** Зануляване на JS буфер (не гарантира, че JS енджинът не е правил копия — вж. README). */
internal fun Uint8Array.wipe() {
    zeroUint8Array(this)
}

/** Създава временен JS буфер, ползва го и го зануллява. */
internal inline fun <R> ByteArray.useJs(block: (Uint8Array) -> R): R {
    val js = toUint8Array()
    try {
        return block(js)
    } finally {
        js.wipe()
    }
}
