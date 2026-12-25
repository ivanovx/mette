package org.mette.protocol.domain.session

import org.mette.crypto.CryptoSuite
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.PostQuantumHeader
import org.mette.protocol.PostQuantumRatchet

/** Общото между инициаторската и отговарящата страна при създаване на нова сесия. */
internal object SessionStarts {
    fun newSessionId(suite: CryptoSuite): String = suite.random.nextBytes(16).toHexString()

    /** ML-KEM ratchet само за V3; [chainsSinceKey] = интервалът значи, че първият отговор вече обявява ключ. */
    fun newPostQuantumRatchet(version: Int, chainsSinceKey: Int): PostQuantumRatchet? =
        if (version == ProtocolVersion.V3) PostQuantumRatchet(PostQuantumHeader.EMPTY, null, null, chainsSinceKey) else null
}
