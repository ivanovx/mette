package org.mette.protocol.storage

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * [BlobStore] с пълно копие в паметта върху асинхронен [BlobBackend]. Транзакцията изпълнява [BlobStore.transaction]
 * блока СИНХРОННО върху паметта (така SQL-подобният блокиращ договор важи и за браузъра), после записва промените
 * в backend-а с ЕДИН атомарен commit. Ако commit-ът се провали, паметта не се променя (rollback).
 *
 * Подходящ за състояние, което се побира в паметта (сесии, prekeys — малки). ВАЖНО: backend-ът трябва да осигури
 * ЕДИН писател (в браузъра — Web Lock между табовете), иначе два процеса биха си презаписвали състоянието.
 */
public class CachingBlobStore private constructor(
    private val backend: BlobBackend,
    private val cache: HashMap<String, HashMap<String, ByteArray>>,
) : BlobStore {
    private val mutex = Mutex()

    override suspend fun <T> transaction(block: (BlobTransaction) -> T): T =
        mutex.withLock {
            val overlay = OverlayTransaction(cache)
            val result = block(overlay)
            val changes = overlay.changes()
            if (changes.isNotEmpty()) backend.commit(changes) // при грешка нищо не е приложено в паметта
            overlay.applyTo(cache)
            result
        }

    public companion object {
        /** Зарежда цялото състояние от [backend] в паметта. */
        public suspend fun open(backend: BlobBackend): CachingBlobStore {
            val cache = HashMap<String, HashMap<String, ByteArray>>()
            for (row in backend.loadAll()) {
                require(BlobKeys.isValidTable(row.table) && BlobKeys.isValidKey(row.key)) { "backend returned an invalid name" }
                cache.getOrPut(row.table) { HashMap() }[row.key] = row.value
            }
            return CachingBlobStore(backend, cache)
        }
    }
}
