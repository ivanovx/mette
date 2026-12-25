package org.mette.protocol.domain.session

import org.mette.protocol.InternalMetteApi

@InternalMetteApi
public class ConsumedKey(
    public val scope: String,
    public val keyId: ByteArray,
    public val counter: Long,
)
