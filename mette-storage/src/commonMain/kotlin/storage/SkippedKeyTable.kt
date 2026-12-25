package org.mette.protocol.storage

import org.mette.crypto.SecretBytes
import org.mette.protocol.application.port.Clock
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.domain.session.SkippedKeyPut
import org.mette.protocol.domain.session.SkippedKeyRef
import org.mette.protocol.domain.session.fairEvictions

/** Таблица на пропуснатите ключове; общa за [PersistentSkippedKeyCache] и атомарния commit на сесиите. */
internal class SkippedKeyTable(
    private val protector: AtRestProtector,
    private val maxEntries: Int,
    private val ttlMillis: Long,
    private val clock: Clock,
) {
    private class Meta(val expiresAt: Long, val seq: Long)

    fun get(tx: BlobTransaction, scope: String, keyId: ByteArray, counter: Long): SecretBytes? {
        val key = StoreKeys.skipped(scope, keyId, counter)
        val raw = tx.get(Tables.SKIPPED, key) ?: return null
        val meta = meta(raw)
        if (meta.expiresAt <= clock.nowMillis()) {
            tx.delete(Tables.SKIPPED, key)
            return null
        }
        return SecretBytes.adopt(protector.openFrom(Tables.SKIPPED, key, raw.copyOfRange(HEADER, raw.size)))
    }

    fun remove(tx: BlobTransaction, scope: String, keyId: ByteArray, counter: Long): Boolean {
        val key = StoreKeys.skipped(scope, keyId, counter)
        val existed = tx.get(Tables.SKIPPED, key) != null
        tx.delete(Tables.SKIPPED, key)
        return existed
    }

    fun clearScope(tx: BlobTransaction, scope: String) {
        tx.scan(Tables.SKIPPED, StoreKeys.skippedScopePrefix(scope)).forEach { tx.delete(Tables.SKIPPED, it.key) }
    }

    /** Първо премахва, после добавя; изселването (изтекли, после [fairEvictions]) става ЕДИН път на транзакция. */
    fun apply(tx: BlobTransaction, puts: List<SkippedKeyPut>, removes: List<SkippedKeyRef>) {
        for (r in removes) tx.delete(Tables.SKIPPED, StoreKeys.skipped(r.scopeId, r.keyId, r.counter))
        if (puts.isEmpty()) return

        val now = clock.nowMillis()
        val live = LinkedHashMap<String, Long>()
        for (entry in tx.scan(Tables.SKIPPED, "")) {
            val meta = meta(entry.value)
            if (meta.expiresAt <= now) tx.delete(Tables.SKIPPED, entry.key) else live[entry.key] = meta.seq
        }

        var seq = readSeq(tx)
        for (p in puts) {
            val key = StoreKeys.skipped(p.scopeId, p.keyId, p.counter)
            val sealed = p.messageKey.withBytes { protector.seal(it, StoreKeys.context(Tables.SKIPPED, key)) }
            val w = BinaryWriter(HEADER + sealed.size)
            w.u64(now + ttlMillis)
            w.u64(seq)
            w.bytes(sealed)
            tx.put(Tables.SKIPPED, key, w.toByteArray())
            live.remove(key)
            live[key] = seq
            seq++
        }
        writeSeq(tx, seq)

        if (live.size > maxEntries) {
            val oldestFirst = live.entries.sortedBy { it.value }.map { it.key }
            fairEvictions(oldestFirst, maxEntries, StoreKeys::skippedScope).forEach { tx.delete(Tables.SKIPPED, it) }
        }
    }

    private fun meta(raw: ByteArray): Meta =
        decoding {
            val r = BinaryReader(raw)
            Meta(r.u64(), r.u64())
        }

    private fun readSeq(tx: BlobTransaction): Long =
        tx.get(Tables.META, SEQ_KEY)?.let { decoding { BinaryReader(it).u64() } } ?: 0L

    private fun writeSeq(tx: BlobTransaction, seq: Long) {
        val w = BinaryWriter(8)
        w.u64(seq)
        tx.put(Tables.META, SEQ_KEY, w.toByteArray())
    }

    private companion object {
        const val HEADER = 16
        const val SEQ_KEY = "skipped-seq"
    }
}
