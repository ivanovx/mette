package org.mette.protocol.application.port

/**
 * Източник на време в милисекунди. Engine-ът, `PreKeyManager` и трайните стореве очакват стенен часовник (Unix epoch):
 * възрастта на bundle-ите и TTL на пропуснатите ключове трябва да оцеляват при рестарт. In-memory кешът може да ползва
 * монотонен часовник, защото времената му не надживяват процеса.
 */
public fun interface Clock {
    public fun nowMillis(): Long
}
