package org.mette.protocol.domain.account

/**
 * Получена, но още НЕпотвърдена идентичност. Всеки, който е видял заявката за свързване, може да изпрати валиден плик,
 * затова потребителят трябва да сравни [verificationCode] с кода на основното устройство
 * ([DeviceLinkAuthorizer.verificationCode]) и едва тогава се вика [confirm]. При разлика — [close].
 */
public class PendingLink internal constructor(
    /** 30 цифри в 6 групи. Не го съкращавай: къс код може да бъде подбран чрез пробване. */
    public val verificationCode: String,
    private var provisioned: ProvisionedIdentity?,
) : AutoCloseable {
    /** Потребителят е потвърдил, че кодовете съвпадат. Предава собствеността върху идентичността; еднократно. */
    public fun confirm(): ProvisionedIdentity =
        checkNotNull(provisioned) { "link already confirmed or rejected" }.also { provisioned = null }

    override fun close() {
        provisioned?.identity?.close()
        provisioned = null
    }
}
