package org.mette.protocol.domain.session

public class SkippedKeyRef(
    public val scopeId: String,
    public val keyId: ByteArray,
    public val counter: Long,
)
