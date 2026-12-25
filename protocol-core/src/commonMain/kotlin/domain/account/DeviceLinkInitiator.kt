package org.mette.protocol.domain.account

import org.mette.crypto.CryptoSuite
import org.mette.crypto.ProtocolVersion
import org.mette.protocol.wire.LinkingRequest

/** Страна на НОВОТО устройство. */
public class DeviceLinkInitiator(private val suite: CryptoSuite) {
    public fun start(nowMillis: Long): LinkingSession {
        val ephemeral = suite.keyAgreement.generateKeyPair()
        val request = LinkingRequest(
            ProtocolVersion.V1, suite.suiteId, ephemeral.publicKey,
            suite.random.nextBytes(LinkingRequest.LINK_ID_SIZE), nowMillis,
        )
        return LinkingSession(suite, ephemeral, request)
    }
}
