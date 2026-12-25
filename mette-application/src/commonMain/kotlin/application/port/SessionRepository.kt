package org.mette.protocol.application.port

import org.mette.protocol.PeerAddress
import org.mette.protocol.domain.session.SessionRecord

/**
 * Хранилище сесии, по устройство на peer. [load] връща независимо копие; [saveAtomic] заменя целия запис атомарно.
 */
public interface SessionRepository : SessionIndex {
    public suspend fun load(peer: PeerAddress): SessionRecord?

    public suspend fun saveAtomic(peer: PeerAddress, record: SessionRecord)

    public suspend fun remove(peer: PeerAddress)
}
