package org.mette.protocol.storage.memory

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.mette.protocol.PeerAddress
import org.mette.protocol.application.port.SessionRepository
import org.mette.protocol.application.port.VolatileProtocolState
import org.mette.protocol.domain.session.SessionRecord

public class InMemorySessionStore : SessionRepository, VolatileProtocolState {
    private val mutex = Mutex()
    private val records = HashMap<PeerAddress, SessionRecord>()

    override suspend fun load(peer: PeerAddress): SessionRecord? = mutex.withLock { records[peer]?.copy() }

    override suspend fun saveAtomic(peer: PeerAddress, record: SessionRecord) {
        mutex.withLock { records.put(peer, record.copy())?.close() }
    }

    override suspend fun remove(peer: PeerAddress) {
        mutex.withLock { records.remove(peer)?.close() }
    }

    override suspend fun sessionRegistrationId(peer: PeerAddress): Int? =
        mutex.withLock { records[peer]?.current?.remoteRegistrationId }

    override suspend fun deleteSession(peer: PeerAddress) {
        remove(peer)
    }
}
