package org.mette.protocol.domain.trust

import org.mette.protocol.ProtocolError

public class BundlePolicy(
    public val maxSignedPreKeyAgeMillis: Long = 30L * 24 * 60 * 60 * 1000,
    public val maxClockSkewMillis: Long = 5L * 60 * 1000,
    public val identityChangePolicy: IdentityChangePolicy = IdentityChangePolicy.REJECT,
    /**
     * При `true` се приемат само хибридни (V2/V3, ML-KEM-768) handshake-и — и изходящи, и входящи; класическите дават
     * [ProtocolError.PostQuantumUnavailable]. Устройство с V3 prekey не може да бъде свалено до V1 и без това;
     * настройката пази срещу отсрещни страни, които още публикуват V1/V2 prekey.
     */
    public val requirePostQuantum: Boolean = false,
) {
    init {
        require(maxSignedPreKeyAgeMillis >= 1 && maxClockSkewMillis >= 0)
    }
}
