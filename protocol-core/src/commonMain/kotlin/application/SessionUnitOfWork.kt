package org.mette.protocol.application

import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.application.port.TransactionalSessionStore
import org.mette.protocol.domain.session.SessionOutcome
import org.mette.protocol.domain.session.SessionRecord
import org.mette.protocol.domain.session.SessionState
import org.mette.protocol.domain.session.SkippedKeyPut
import org.mette.protocol.domain.session.SkippedKeyRef
import org.mette.protocol.storage.memory.InMemorySessionStore
import org.mette.protocol.storage.memory.InMemorySkippedKeyCache

/**
 * Записва резултата от успешно дешифриране: новото ratchet състояние и промените в пропуснатите ключове заедно.
 * Трайни адаптери без обща транзакция се отказват, преди да променят нещо.
 */
internal class SessionUnitOfWork(private val context: EngineContext) {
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
                context.deliveryStore().commitIncoming(
                    peer = peer,
                    record = next,
                    skippedKeys = puts,
                    removedSkippedKeys = removes,
                    messageId = delivery.messageId,
                    requestDigest = delivery.requestDigest,
                    plaintext = outcome.plaintext,
                )
            }
        } finally {
            next?.close()
        }
    }

    /** Записва сесията и skipped-key промените атомарно за persistent/custom адаптери. */
    suspend fun apply(
        peer: PeerAddress,
        record: SessionRecord?,
        puts: List<SkippedKeyPut>,
        removes: List<SkippedKeyRef>,
    ) {
        val sessions = context.sessions
        val skippedKeys = context.skippedKeys
        val transactional = sessions as? TransactionalSessionStore
        if (transactional != null) {
            transactional.commit(peer, record, puts, removes)
            return
        }
        if (sessions !is InMemorySessionStore || skippedKeys !is InMemorySkippedKeyCache) {
            throw ProtocolError.AtomicStorageRequired()
        }
        for (p in puts) skippedKeys.putBounded(p.scopeId, p.keyId, p.counter, p.messageKey)
        for (r in removes) skippedKeys.remove(r.scopeId, r.keyId, r.counter)
        if (record != null) sessions.saveAtomic(peer, record)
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
