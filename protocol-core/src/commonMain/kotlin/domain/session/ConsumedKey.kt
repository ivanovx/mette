package org.mette.protocol.domain.session

internal class ConsumedKey(
    val scope: String,
    val keyId: ByteArray,
    val counter: Long,
)
