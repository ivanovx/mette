package org.mette.protocol

/** Whether a persisted message payload is still awaiting application acknowledgement. */
public enum class ProtocolDeliveryStatus {
    PENDING,
    ACKNOWLEDGED,
}
