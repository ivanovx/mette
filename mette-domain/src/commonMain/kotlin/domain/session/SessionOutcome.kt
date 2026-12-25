package org.mette.protocol.domain.session

import org.mette.protocol.InternalMetteApi

@InternalMetteApi
public class SessionOutcome(
    public val plaintext: ByteArray,
    public val newState: SessionState?,
    public val skipped: List<SkippedEntry>,
    public val consumed: ConsumedKey?,
) : AutoCloseable {
    override fun close() {
        newState?.close()
        skipped.forEach { it.seed.wipe() }
    }
}
