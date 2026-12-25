package org.mette.protocol.application

import org.mette.protocol.InternalMetteApi

@InternalMetteApi
public object ProtocolDeliveryIds {
    public fun validate(messageId: String) {
        require(messageId.encodeToByteArray().size in 1..256) {
            "message ID must contain between 1 and 256 UTF-8 bytes"
        }
    }
}
