package org.mette.backend

import org.mette.protocol.ProtocolError
import org.mette.protocol.domain.account.LinkingRequest
import org.mette.protocol.domain.account.ProvisioningEnvelope
import org.mette.protocol.wire.decode

/** Структурна проверка на съобщенията за свързване на устройство, които сървърът само препраща. */
public object LinkingValidator {
    @JvmStatic
    @Throws(ProtocolError::class)
    public fun checkLinkingRequest(bytes: ByteArray) {
        LinkingRequest.decode(bytes)
    }

    @JvmStatic
    @Throws(ProtocolError::class)
    public fun checkProvisioningEnvelope(bytes: ByteArray) {
        ProvisioningEnvelope.decode(bytes)
    }
}
