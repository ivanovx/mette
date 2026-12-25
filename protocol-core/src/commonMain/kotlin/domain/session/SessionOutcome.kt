package org.mette.protocol.domain.session

internal class SessionOutcome(
    val plaintext: ByteArray,
    val newState: SessionState?,
    val skipped: List<SkippedEntry>,
    val consumed: ConsumedKey?,
) : AutoCloseable {
    override fun close() {
        newState?.close()
        skipped.forEach { it.seed.wipe() }
    }
}
