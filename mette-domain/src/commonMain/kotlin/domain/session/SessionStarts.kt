package org.mette.protocol.domain.session

import org.mette.crypto.CryptoSuite
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.InternalMetteApi

/** Общото между инициаторската и отговарящата страна при създаване на нова сесия. */
@InternalMetteApi
public object SessionStarts {
    public fun newSessionId(suite: CryptoSuite): String = suite.random.nextBytes(16).toHexString()

    /** ML-KEM ratchet само за V3; [chainsSinceKey] = интервалът значи, че първият отговор вече обявява ключ. */
    public fun newPostQuantumRatchet(version: Int, chainsSinceKey: Int): PostQuantumRatchet? =
        if (version == ProtocolVersion.V3) PostQuantumRatchet(PostQuantumHeader.EMPTY, null, null, chainsSinceKey) else null
}
