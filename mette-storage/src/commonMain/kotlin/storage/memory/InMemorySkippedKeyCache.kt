package org.mette.protocol.storage.memory

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.mette.crypto.SecretBytes
import org.mette.protocol.ProtocolLimits
import org.mette.protocol.application.port.Clock
import org.mette.protocol.application.port.SkippedKeyCache
import org.mette.protocol.application.port.VolatileProtocolState

/**
 * In-memory реализация. Еднакъв TTL прави реда на вмъкване и ред на изтичане. При препълване се маха най-старият ключ на
 * НАЙ-ГОЛЕМИЯ обхват (същото правило като [fairEvictions]), така че един събеседник не изтласква ключовете на другите.
 */
public class InMemorySkippedKeyCache(
    private val maxEntries: Int,
    private val ttlMillis: Long,
    private val clock: Clock = MonotonicClock,
) : SkippedKeyCache, VolatileProtocolState {
    public constructor(limits: ProtocolLimits, clock: Clock = MonotonicClock) :
        this(limits.maxCachedSkippedKeys, limits.skippedKeyTtlMillis, clock)

    private class Entry(val key: SecretBytes, val expiresAt: Long, val seq: Long)

    private val mutex = Mutex()
    private val scopes = HashMap<String, LinkedHashMap<String, Entry>>()
    private var size = 0
    private var nextSeq = 0L

    init {
        require(maxEntries >= 1 && ttlMillis >= 1)
    }

    override suspend fun get(scopeId: String, keyId: ByteArray, counter: Long): SecretBytes? =
        mutex.withLock {
            purgeExpired()
            scopes[scopeId]?.get(idOf(keyId, counter))?.key?.copy()
        }

    override suspend fun remove(scopeId: String, keyId: ByteArray, counter: Long): Boolean =
        mutex.withLock { removeEntry(scopeId, idOf(keyId, counter)) }

    override suspend fun putBounded(scopeId: String, keyId: ByteArray, counter: Long, messageKey: SecretBytes) {
        mutex.withLock {
            purgeExpired()
            val id = idOf(keyId, counter)
            removeEntry(scopeId, id)
            scopes.getOrPut(scopeId) { LinkedHashMap() }[id] = Entry(messageKey.copy(), clock.nowMillis() + ttlMillis, nextSeq++)
            size++
            while (size > maxEntries) {
                val largest = scopes.entries.maxWith(
                    compareBy<Map.Entry<String, LinkedHashMap<String, Entry>>> { it.value.size }
                        .thenByDescending { it.value.values.first().seq },
                )
                removeEntry(largest.key, largest.value.keys.first())
            }
        }
    }

    override suspend fun clearScope(scopeId: String) {
        mutex.withLock {
            val entries = scopes.remove(scopeId) ?: return@withLock
            entries.values.forEach { it.key.wipe() }
            size -= entries.size
        }
    }

    private fun removeEntry(scopeId: String, id: String): Boolean {
        val entries = scopes[scopeId] ?: return false
        val removed = entries.remove(id) ?: return false
        removed.key.wipe()
        size--
        if (entries.isEmpty()) scopes.remove(scopeId)
        return true
    }

    private fun purgeExpired() {
        val now = clock.nowMillis()
        val scopeIterator = scopes.values.iterator()
        while (scopeIterator.hasNext()) {
            val entries = scopeIterator.next()
            val iterator = entries.values.iterator()
            while (iterator.hasNext()) {
                val entry = iterator.next()
                if (entry.expiresAt > now) break
                entry.key.wipe()
                iterator.remove()
                size--
            }
            if (entries.isEmpty()) scopeIterator.remove()
        }
    }

    private fun idOf(keyId: ByteArray, counter: Long) = keyId.toHexString() + "|" + counter
}
