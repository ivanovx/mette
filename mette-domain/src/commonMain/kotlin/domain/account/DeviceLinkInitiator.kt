package org.mette.protocol.domain.account

import org.mette.crypto.CryptoSuite
import org.mette.crypto.ProtocolVersion

/** Страна на НОВОТО устройство: създава собствените си ключове и ги изпраща за удостоверяване. */
public class DeviceLinkInitiator(private val suite: CryptoSuite) {
    public fun start(nowMillis: Long): LinkingSession {
        val ephemeral = suite.keyAgreement.generateKeyPair()
        val deviceKeys = IdentityKeyPair.generate(suite)
        val request = LinkingRequest(
            ProtocolVersion.V1, suite.suiteId, ephemeral.publicKey, deviceKeys.publicKeys,
            suite.random.nextBytes(LinkingRequest.LINK_ID_SIZE), nowMillis,
        )
        return LinkingSession(suite, ephemeral, deviceKeys, request)
    }
}
