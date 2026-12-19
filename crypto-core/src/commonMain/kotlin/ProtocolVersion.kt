package org.mette.crypto

public object ProtocolVersion {
    public const val V1: Int = 1
    public const val V2: Int = 2

    /** Постквантов handshake с резервен ключ, ML-KEM ratchet и случайна сол във всяко съобщение. */
    public const val V3: Int = 3
}
