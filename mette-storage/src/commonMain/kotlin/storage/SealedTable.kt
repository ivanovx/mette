package org.mette.protocol.storage

import org.mette.protocol.wire.decode

/**
 * Таблица, чиито стойности са шифровани от [protector] и вързани към (таблица, ключ). Единственото място, което
 * превежда между запечатан blob и обект; чистите буфери се зануляват винаги.
 */
internal class SealedTable(private val protector: AtRestProtector, private val table: String) {
    /** Занулява [plaintext]. */
    fun put(tx: BlobTransaction, key: String, plaintext: ByteArray) {
        tx.put(table, key, protector.sealTo(table, key, plaintext))
    }

    fun <T> read(tx: BlobTransaction, key: String, decode: (ByteArray) -> T): T? =
        tx.get(table, key)?.let { open(key, it, decode) }

    /** Всички записи, подредени по ключ. */
    fun <T> readAll(tx: BlobTransaction, decode: (key: String, plaintext: ByteArray) -> T): List<T> =
        tx.scan(table, "").map { entry -> open(entry.key, entry.value) { decode(entry.key, it) } }

    fun contains(tx: BlobTransaction, key: String): Boolean = tx.get(table, key) != null

    fun count(tx: BlobTransaction): Int = tx.scan(table, "").size

    fun delete(tx: BlobTransaction, key: String): Unit = tx.delete(table, key)

    /** `true`, ако записът е съществувал. */
    fun remove(tx: BlobTransaction, key: String): Boolean = contains(tx, key).also { delete(tx, key) }

    private inline fun <T> open(key: String, sealed: ByteArray, decode: (ByteArray) -> T): T {
        val plaintext = protector.openFrom(table, key, sealed)
        try {
            return decode(plaintext)
        } finally {
            plaintext.fill(0)
        }
    }
}
