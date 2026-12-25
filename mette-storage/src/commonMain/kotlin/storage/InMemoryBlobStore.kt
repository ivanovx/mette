package org.mette.protocol.storage

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * In-memory implementation with rollback via [OverlayTransaction]; intended for tests and development.
 */
public class InMemoryBlobStore : BlobStore {
    private val mutex = Mutex()
    private val tables = HashMap<String, HashMap<String, ByteArray>>()

    override suspend fun <T> transaction(block: (BlobTransaction) -> T): T =
        mutex.withLock {
            val overlay = OverlayTransaction(tables)
            val result = block(overlay)
            overlay.applyTo(tables)
            result
        }
}
