package org.mette.protocol.domain.session

import org.mette.crypto.SecretBytes

internal class SkippedEntry(
    val keyId: ByteArray,
    val number: Long,
    val seed: SecretBytes,
)
