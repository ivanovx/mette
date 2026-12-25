package org.mette.protocol.domain.session

import org.mette.crypto.MlKem768KeyPair
import org.mette.crypto.MlKem768PublicKey

/**
 * Състоянието на ML-KEM ratchet-а в една V3 сесия. Неизменяемо; стъпките създават нов обект.
 *
 * Нова изпращаща верига се започва само след съобщение от насрещната страна по нашата предишна верига или по-нова от
 * нея, затова полетата в [header] със сигурност са стигнали до нея и няма нужда от отделно потвърждаване.
 */
public class PostQuantumRatchet(
    /** Полетата, които носи всяко съобщение от текущата изпращаща верига. */
    public val header: PostQuantumHeader,
    /** Обявен наш ключ, за който още не е дошъл шифротекст; унищожава се при първото ползване. */
    public val selfKey: MlKem768KeyPair?,
    /** Последният ключ на насрещната страна, към който още не сме капсулирали. */
    public val remoteKey: MlKem768PublicKey?,
    /** Брой изпращащи вериги, откакто последно обявихме ключ. */
    public val chainsSinceKey: Int,
) : AutoCloseable {
    init {
        require(chainsSinceKey >= 0) { "chainsSinceKey must be non-negative" }
    }

    public fun copy(): PostQuantumRatchet =
        PostQuantumRatchet(
            header, selfKey?.let { MlKem768KeyPair(it.publicKey, it.privateKey.copy()) }, remoteKey, chainsSinceKey,
        )

    override fun close() {
        selfKey?.close()
    }
}
