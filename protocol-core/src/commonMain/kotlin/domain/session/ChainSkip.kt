package org.mette.protocol.domain.session

/** Резултат от [RatchetChain.skipTo]: веригата след пропускането и ключовете на пропуснатите съобщения. */
public class ChainSkip(
    public val chainAfter: RatchetChain,
    public val skipped: List<ChainMessage>,
) : AutoCloseable {
    override fun close() {
        chainAfter.close()
        skipped.forEach { it.seed.wipe() }
    }
}
