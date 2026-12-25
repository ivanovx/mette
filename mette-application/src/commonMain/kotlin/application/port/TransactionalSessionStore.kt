package org.mette.protocol.application.port

import org.mette.protocol.PeerAddress
import org.mette.protocol.domain.session.SessionRecord
import org.mette.protocol.domain.session.SkippedKeyPut
import org.mette.protocol.domain.session.SkippedKeyRef

/**
 * Сесиен стор, който записва сесията и пропуснатите ключове в една транзакция.
 */
public interface TransactionalSessionStore : SessionRepository {
    /** Атомарно: [remove], после [put], после — ако не е null — [record]. */
    public suspend fun commit(
        peer: PeerAddress,
        record: SessionRecord?,
        put: List<SkippedKeyPut>,
        remove: List<SkippedKeyRef>,
    )
}
