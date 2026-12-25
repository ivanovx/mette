@file:OptIn(ExperimentalWasmJsInterop::class)

package org.mette.storage.idb

import kotlin.coroutines.cancellation.CancellationException
import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.await
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.mette.protocol.ProtocolError
import org.mette.protocol.storage.BlobBackend
import org.mette.protocol.storage.BlobChange
import org.mette.protocol.storage.BlobRow

private fun ByteArray.toUint8Array(): Uint8Array {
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

private fun Uint8Array.toByteArrayCopy(): ByteArray {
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

/** Maps browser failures to the protocol storage error while preserving cancellation and protocol errors. */
private suspend fun <T> storage(block: suspend () -> T): T =
    try {
        block()
    } catch (e: CancellationException) {
        throw e
    } catch (e: ProtocolError) {
        throw e
    } catch (e: Throwable) {
        throw ProtocolError.StorageError(e)
    }

/**
 * [BlobBackend] backed by IndexedDB. Each commit uses one strict read/write transaction and [open] acquires an
 * exclusive Web Lock for the lifetime of the backend by default.
 */
public class IndexedDbBlobBackend private constructor(
    private val db: JsAny,
    private val lockName: String?,
) : BlobBackend {
    private val mutex = Mutex()
    private var closed = false

    override suspend fun loadAll(): List<BlobRow> =
        mutex.withLock {
            checkOpen()
            storage {
                val result = jsLoadAll(db).await() ?: throw ProtocolError.StorageError()
                val keys = jsResultKeys(result)
                val values = jsResultValues(result)
                List(jsLength(keys)) { i ->
                    val composite = jsKeyAt(keys, i)
                    val separator = composite.indexOf('/')
                    if (separator <= 0) throw ProtocolError.StorageError()
                    BlobRow(
                        composite.substring(0, separator),
                        composite.substring(separator + 1),
                        jsValueAt(values, i).toByteArrayCopy(),
                    )
                }
            }
        }

    override suspend fun commit(changes: List<BlobChange>) {
        mutex.withLock {
            checkOpen()
            val ops = jsNewOps()
            for (change in changes) {
                val key = "${change.table}/${change.key}"
                val value = change.value
                if (value == null) jsDeleteOp(ops, key) else jsPutOp(ops, key, value.toUint8Array())
            }
            storage { jsCommit(db, ops).await() }
        }
    }

    public suspend fun close() {
        mutex.withLock {
            if (closed) return@withLock
            closed = true
            withContext(NonCancellable) {
                try {
                    storage { jsCloseDb(db).await() }
                } finally {
                    if (lockName != null) storage { jsReleaseLock(lockName).await() }
                }
            }
        }
    }

    private fun checkOpen() {
        if (closed) throw ProtocolError.StorageError(IllegalStateException("IndexedDB backend is closed"))
    }

    public companion object {
        public suspend fun open(name: String, requireExclusiveLock: Boolean = true): IndexedDbBlobBackend {
            var lockAcquired = false
            var db: JsAny? = null
            try {
                withContext(NonCancellable) {
                    if (requireExclusiveLock) {
                        when (storage { jsString(jsAcquireLock(name).await()) }) {
                            "acquired" -> lockAcquired = true
                            "busy" -> throw ProtocolError.StorageError(
                                IllegalStateException("another tab already owns this E2EE state"),
                            )
                            else -> throw ProtocolError.StorageError(
                                IllegalStateException("Web Locks API is not available"),
                            )
                        }
                    }
                    db = storage { jsOpenDb(name).await() ?: throw ProtocolError.StorageError() }
                }
            } catch (e: Throwable) {
                withContext(NonCancellable) {
                    try {
                        db?.let { storage { jsCloseDb(it).await() } }
                    } finally {
                        if (lockAcquired) storage { jsReleaseLock(name).await() }
                    }
                }
                throw e
            }
            return IndexedDbBlobBackend(checkNotNull(db), if (lockAcquired) name else null)
        }
    }
}
