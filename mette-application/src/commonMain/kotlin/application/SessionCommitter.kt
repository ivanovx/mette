package org.mette.protocol.application

import org.mette.protocol.PeerAddress
import org.mette.protocol.domain.session.SessionOutcome
import org.mette.protocol.domain.session.SessionRecord
import org.mette.protocol.domain.session.SessionState
import org.mette.protocol.domain.session.SkippedKeyPut
import org.mette.protocol.domain.session.SkippedKeyRef

/**
 * Записва резултата от успешно дешифриране: новото ratchet състояние и промените в пропуснатите ключове заедно.
 * Трайни адаптери без обща транзакция се отказват, преди да променят нещо.
 */
internal class SessionCommitter(private val context: EngineContext) {
    /**
     * [index] е позицията на успешната сесия в `[current] + previous`. Архивирана сесия, която е дешифрирала,
     * става текуща.
     */
    suspend fun commit(
        peer: PeerAddress,
        record: SessionRecord,
        index: Int,
        sessionId: String,
        outcome: SessionOutcome,
        delivery: DeliveryRequest? = null,
    ) {
        val puts = outcome.skipped.map { SkippedKeyPut(sessionId, it.keyId, it.number, it.seed) }
        val removes = listOfNotNull(outcome.consumed?.let { SkippedKeyRef(it.scope, it.keyId, it.counter) })
        val next = nextRecord(record, index, outcome.newState)
        try {
            if (delivery == null) {
                apply(peer, next, puts, removes)
            } else {
                context.transactions().transaction { tx ->
                    if (tx.inbox.isRepeated(peer, delivery)) return@transaction
                    tx.applySkippedKeys(puts, removes)
                    if (next != null) tx.saveSession(peer, next)
                    tx.inbox.storePending(peer, delivery, outcome.plaintext)
                }
            }
        } finally {
            next?.close()
        }
    }

    /** Записва сесията и промените в пропуснатите ключове в една транзакция (или поотделно, ако всичко е в паметта). */
    suspend fun apply(
        peer: PeerAddress,
        record: SessionRecord?,
        puts: List<SkippedKeyPut>,
        removes: List<SkippedKeyRef>,
    ) {
        if (!context.volatileSessions) {
            context.transactions().transaction { tx ->
                tx.applySkippedKeys(puts, removes)
                if (record != null) tx.saveSession(peer, record)
            }
            return
        }
        val skippedKeys = context.skippedKeys
        for (p in puts) skippedKeys.putBounded(p.scopeId, p.keyId, p.counter, p.messageKey)
        for (r in removes) skippedKeys.remove(r.scopeId, r.keyId, r.counter)
        if (record != null) context.sessions.saveAtomic(peer, record)
    }

    private fun nextRecord(record: SessionRecord, index: Int, newState: SessionState?): SessionRecord? {
        if (index == 0) {
            return if (newState == null) null else SessionRecord(newState.copy(), record.previous.map { it.copy() })
        }
        // успешна е архивирана сесия: тя се повишава до текуща, старата текуща отива в архива
        val promoted = newState?.copy() ?: record.previous[index - 1].copy()
        val archived = ArrayList<SessionState>()
        archived += record.current.archivedCopy()
        record.previous.forEachIndexed { i, s -> if (i != index - 1) archived += s.archivedCopy() }
        while (archived.size > context.limits.maxArchivedSessions) archived.removeAt(archived.size - 1).close()
        return SessionRecord(promoted, archived)
    }
}
