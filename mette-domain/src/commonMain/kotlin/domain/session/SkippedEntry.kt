package org.mette.protocol.domain.session

import org.mette.crypto.SecretBytes
import org.mette.protocol.InternalMetteApi

@InternalMetteApi
public class SkippedEntry(
    public val keyId: ByteArray,
    public val number: Long,
    public val seed: SecretBytes,
)
