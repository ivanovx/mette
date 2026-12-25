package org.mette.backend

/**
 * Резултат от успешна проверка на bundle — само публични данни. Ключовете са на устройството; [accountKey] е ключът
 * на акаунта, който е удостоверил устройството.
 */
public class VerifiedBundle internal constructor(
    public val userId: String,
    public val deviceId: Int,
    public val registrationId: Int,
    private val signingKey: ByteArray,
    private val dhKey: ByteArray,
    private val account: ByteArray,
    public val signedPreKeyId: Int,
    public val signedPreKeyTimestampMillis: Long,
    public val oneTimePreKeyId: Int?,
    public val oneTimeMlKemPreKeyId: Int?,
) {
    public val identitySigningKey: ByteArray get() = signingKey.copyOf()

    public val identityDhKey: ByteArray get() = dhKey.copyOf()

    public val accountKey: ByteArray get() = account.copyOf()
}
