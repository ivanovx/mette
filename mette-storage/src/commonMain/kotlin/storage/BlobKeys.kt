package org.mette.protocol.storage

public object BlobKeys {
    public fun isValidTable(name: String): Boolean = name.length in 1..64 && name.all { it in 'a'..'z' || it == '_' }

    public fun isValidKey(key: String): Boolean = key.length in 1..512 && key.all(::isKeyChar)

    public fun isValidPrefix(prefix: String): Boolean = prefix.length <= 512 && prefix.all(::isKeyChar)

    internal fun requireValid(table: String, key: String) {
        require(isValidTable(table)) { "invalid table name" }
        require(isValidKey(key)) { "invalid key" }
    }

    internal fun requireValidPrefix(table: String, prefix: String) {
        require(isValidTable(table)) { "invalid table name" }
        require(isValidPrefix(prefix)) { "invalid key prefix" }
    }

    private fun isKeyChar(c: Char): Boolean = c in 'a'..'z' || c in '0'..'9' || c == '.' || c == '|' || c == ':' || c == '-'
}
