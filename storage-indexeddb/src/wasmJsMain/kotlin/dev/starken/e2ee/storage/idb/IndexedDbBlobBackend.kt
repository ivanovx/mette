@file:OptIn(ExperimentalWasmJsInterop::class)

package dev.starken.e2ee.storage.idb

import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.storage.BlobBackend
import dev.starken.e2ee.protocol.storage.BlobChange
import dev.starken.e2ee.protocol.storage.BlobRow
import dev.starken.e2ee.protocol.storage.BlobStore
import dev.starken.e2ee.protocol.storage.BlobTransaction
import dev.starken.e2ee.protocol.storage.CachingBlobStore
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.await
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlin.coroutines.cancellation.CancellationException
import kotlin.js.ExperimentalWasmJsInterop
import kotlin.js.JsAny

private fun ByteArray.toUint8Array(): Uint8Array {
    val out = newUint8Array(size)
    for (i in indices) setUint8ArrayValue(out, i, this[i])
    return out
}

private fun Uint8Array.toByteArrayCopy(): ByteArray = ByteArray(length) { uint8ArrayValue(this, it) }

/** Всяка JS грешка става [ProtocolError.StorageError]; отмяната на корутината и протоколните грешки минават непроменени. */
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
 * [BlobBackend] върху IndexedDB. Двете гаранции, от които зависи коректността на протокола:
 *  1. [commit] е ЕДИН readwrite IndexedDB transaction (атомарен, `durability: 'strict'`);
 *  2. ЕДИН писател: при [open] се взема изключителен Web Lock за цялото време на живот на backend-а. Втори таб/прозорец
 *     на същото приложение получава [ProtocolError.StorageError] вместо да презапише ratchet състоянието (иначе
 *     два таба биха разминали сесиите и биха преизползвали ключове). [close] чака активните транзакции и освобождава ключалката.
 *
 * НЕ Е тестван в Node (там няма IndexedDB/Web Locks) — изисква тест в истински браузър.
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
                    BlobRow(composite.substring(0, separator), composite.substring(separator + 1), jsValueAt(values, i).toByteArrayCopy())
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

    /** Затваря базата и освобождава Web Lock-а (друг таб може да поеме). */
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
        /**
         * @param requireExclusiveLock `true` (по подразбиране) = откажи, ако друг таб държи състоянието или браузърът
         * няма Web Locks. `false` само за тестове/среди без Web Locks — НЕ в продукция.
         */
        public suspend fun open(name: String, requireExclusiveLock: Boolean = true): IndexedDbBlobBackend {
            var lockAcquired = false
            var db: JsAny? = null
            try {
                withContext(NonCancellable) {
                    if (requireExclusiveLock) {
                        when (storage { jsString(jsAcquireLock(name).await()) }) {
                            "acquired" -> lockAcquired = true
                            "busy" -> throw ProtocolError.StorageError(IllegalStateException("another tab already owns this E2EE state"))
                            else -> throw ProtocolError.StorageError(IllegalStateException("Web Locks API is not available"))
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

/**
 * Готов [BlobStore] за браузъра: IndexedDB + кеш в паметта + един писател. Резултатът се подава на
 * `PersistentState`/`PersistentIdentityKeyStore`. При грешка при зареждане ключалката се освобождава.
 */
public class BrowserBlobStore internal constructor(
    private val cache: CachingBlobStore,
    private val backend: IndexedDbBlobBackend,
) : BlobStore {
    private val mutex = Mutex()
    private var closed = false

    override suspend fun <T> transaction(block: (BlobTransaction) -> T): T =
        mutex.withLock {
            if (closed) throw ProtocolError.StorageError(IllegalStateException("IndexedDB store is closed"))
            cache.transaction(block)
        }

    /** Затваря store-а след активната транзакция и освобождава Web Lock-а. */
    public suspend fun close() {
        mutex.withLock {
            if (closed) return@withLock
            closed = true
            backend.close()
        }
    }
}

public suspend fun openBrowserBlobStore(name: String, requireExclusiveLock: Boolean = true): BrowserBlobStore {
    val backend = IndexedDbBlobBackend.open(name, requireExclusiveLock)
    return try {
        BrowserBlobStore(CachingBlobStore.open(backend), backend)
    } catch (e: Throwable) {
        withContext(NonCancellable) { backend.close() }
        throw e
    }
}
