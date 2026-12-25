package org.mette.protocol.application.fanout

public enum class FanOutRole {
    /** Устройство на получателя. */
    RECIPIENT,

    /** Друго устройство на ПОДАТЕЛЯ — получава копие, за да е синхронизиран разговорът. */
    SELF_SYNC,
}
