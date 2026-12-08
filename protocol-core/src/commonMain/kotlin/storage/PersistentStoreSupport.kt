package org.mette.protocol.storage

internal fun AtRestProtector.sealTo(table: String, key: String, plaintext: ByteArray): ByteArray =
    try {
        seal(plaintext, StoreKeys.context(table, key))
    } finally {
        plaintext.fill(0)
    }

internal fun AtRestProtector.openFrom(table: String, key: String, sealed: ByteArray): ByteArray =
    open(sealed, StoreKeys.context(table, key))
