package org.mette.storage.idb

import org.mette.protocol.ProtocolError
import org.mette.protocol.storage.BlobStore
import org.mette.protocol.storage.BlobTransaction
import org.mette.protocol.storage.CachingBlobStore
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Browser-ready [BlobStore]: IndexedDB persistence with an in-memory cache and a single active writer.
 * The result can be supplied to persistent protocol repositories.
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
