package org.mette.protocol

/**
 * Част от вътрешния договор между модулите на mette (домейн, wire, приложение, storage), не публично API.
 * Дава достъп до сурови ключове и неконтролирани конструктори; може да се промени без предупреждение.
 * Модулите на mette го включват с `optIn`; външен код не бива да го ползва.
 */
@RequiresOptIn(
    message = "Internal mette API: raw key material and unchecked constructors. Do not use outside mette modules.",
    level = RequiresOptIn.Level.ERROR,
)
@Retention(AnnotationRetention.BINARY)
@Target(
    AnnotationTarget.CLASS,
    AnnotationTarget.FUNCTION,
    AnnotationTarget.PROPERTY,
    AnnotationTarget.CONSTRUCTOR,
    AnnotationTarget.TYPEALIAS,
)
public annotation class InternalMetteApi
