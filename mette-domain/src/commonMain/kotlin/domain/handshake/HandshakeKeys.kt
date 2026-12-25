package org.mette.protocol.domain.handshake

import org.mette.crypto.PublicKeyBytes

/** Какво е ползвал един приет входящ handshake — това трябва да се консумира/запомни атомарно със сесията. */
public class HandshakeKeys(
    public val signedPreKeyId: Int,
    public val oneTimePreKeyId: Int?,
    public val oneTimeMlKemPreKeyId: Int?,
    /** Ефемерният ключ на инициатора: уникален за всеки handshake. */
    public val baseKey: PublicKeyBytes,
) {
    /**
     * Без еднократен ключ нищо не се консумира, така че същото първо съобщение би било прието отново. Затова
     * [baseKey] се помни, докато съществува signed prekey-ят, без който повторението е невъзможно.
     */
    public val needsReplayRecord: Boolean get() = oneTimePreKeyId == null && oneTimeMlKemPreKeyId == null
}
