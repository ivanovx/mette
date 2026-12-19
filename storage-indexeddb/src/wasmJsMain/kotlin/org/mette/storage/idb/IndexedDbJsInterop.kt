@file:JsModule("./indexedDbInterop.mjs")
@file:OptIn(ExperimentalWasmJsInterop::class)

package org.mette.storage.idb

import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny
import kotlin.js.Promise

internal external fun jsOpenDb(name: String): Promise<JsAny?>

internal external fun jsLoadAll(db: JsAny): Promise<JsAny?>

internal external fun jsResultKeys(result: JsAny): JsAny

internal external fun jsResultValues(result: JsAny): JsAny

internal external fun jsLength(array: JsAny): Int

internal external fun jsKeyAt(array: JsAny, index: Int): String

internal external fun jsValueAt(array: JsAny, index: Int): Uint8Array

internal external fun jsNewOps(): JsAny

internal external fun jsPutOp(ops: JsAny, key: String, value: Uint8Array)

internal external fun jsDeleteOp(ops: JsAny, key: String)

internal external fun jsCommit(db: JsAny, ops: JsAny): Promise<JsAny?>

internal external fun jsCloseDb(db: JsAny): Promise<JsAny?>

internal external fun jsAcquireLock(name: String): Promise<JsAny?>

internal external fun jsReleaseLock(name: String): Promise<JsAny?>

internal external fun jsString(value: JsAny?): String

internal external fun newUint8Array(length: Int): Uint8Array

internal external fun uint8ArrayValue(array: Uint8Array, index: Int): Byte

internal external fun setUint8ArrayValue(array: Uint8Array, index: Int, value: Byte)
internal external fun uint8ArrayWord(array: Uint8Array, offset: Int): Int
internal external fun setUint8ArrayWord(array: Uint8Array, offset: Int, word: Int)

internal external fun browserApisAvailable(): Boolean

internal external fun uniqueDatabaseName(): String
