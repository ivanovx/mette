package org.mette.protocol.storage

/**
 * Транзакция като слой от промени върху неизменена [base] карта: четенията минават през слоя, а записите стигат до
 * базата само чрез [applyTo]. Отказът (rollback) е просто изхвърляне на слоя, а цената зависи от броя промени, не от
 * размера на базата. Записаните масиви никога не се променят на място, затова се споделят без копиране.
 */
internal class OverlayTransaction(private val base: Map<String, Map<String, ByteArray>>) : BlobTransaction {
    // null = изтрит запис
    private val writes = LinkedHashMap<String, LinkedHashMap<String, ByteArray?>>()

    override fun get(table: String, key: String): ByteArray? {
        BlobKeys.requireValid(table, key)
        val changed = writes[table]
        if (changed != null && key in changed) return changed[key]?.copyOf()
        return base[table]?.get(key)?.copyOf()
    }

    override fun put(table: String, key: String, value: ByteArray) {
        BlobKeys.requireValid(table, key)
        changesOf(table)[key] = value.copyOf()
    }

    override fun delete(table: String, key: String) {
        BlobKeys.requireValid(table, key)
        changesOf(table)[key] = null
    }

    override fun scan(table: String, prefix: String): List<BlobEntry> {
        BlobKeys.requireValidPrefix(table, prefix)
        val changed = writes[table].orEmpty()
        val entries = ArrayList<BlobEntry>()
        base[table]?.forEach { (key, value) ->
            if (key.startsWith(prefix) && key !in changed) entries += BlobEntry.adopt(key, value)
        }
        changed.forEach { (key, value) ->
            if (value != null && key.startsWith(prefix)) entries += BlobEntry.adopt(key, value)
        }
        entries.sortBy { it.key }
        return entries
    }

    fun changes(): List<BlobChange> =
        writes.flatMap { (table, rows) -> rows.map { (key, value) -> BlobChange.adopt(table, key, value) } }

    fun applyTo(target: HashMap<String, HashMap<String, ByteArray>>) {
        for ((table, rows) in writes) {
            val targetRows = target.getOrPut(table) { HashMap() }
            for ((key, value) in rows) {
                if (value == null) targetRows.remove(key) else targetRows[key] = value
            }
        }
    }

    private fun changesOf(table: String) = writes.getOrPut(table) { LinkedHashMap() }
}
