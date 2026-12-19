package org.mette.protocol.storage

/** Тестов backend: пази редовете в паметта, брои commit-и и може да симулира повреда на commit. */
class FakeBlobBackend(initial: List<BlobRow> = emptyList()) : BlobBackend {
    private val rows = LinkedHashMap<String, BlobRow>()
    var failNextCommit = false

    /** Записът минава, но извикващият не научава — срив веднага след commit. Сторът трябва да се отвори наново. */
    var crashAfterNextCommit = false
    val commits = ArrayList<List<BlobChange>>()

    init {
        initial.forEach { rows["${it.table}/${it.key}"] = it }
    }

    override suspend fun loadAll(): List<BlobRow> = rows.values.toList()

    override suspend fun commit(changes: List<BlobChange>) {
        if (failNextCommit) {
            failNextCommit = false
            throw IllegalStateException("simulated backend failure")
        }
        // атомарно: приложи всичко или нищо (тук е тривиално, защото не може да се провали по средата)
        commits += changes
        for (c in changes) {
            val composite = "${c.table}/${c.key}"
            val value = c.value
            if (value == null) rows.remove(composite) else rows[composite] = BlobRow(c.table, c.key, value)
        }
        if (crashAfterNextCommit) {
            crashAfterNextCommit = false
            throw IllegalStateException("simulated crash after commit")
        }
    }

    fun valueOf(table: String, key: String): ByteArray? = rows["$table/$key"]?.value
}
