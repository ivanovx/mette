package org.mette.protocol

import org.mette.protocol.application.port.SessionIndex

/** Тестов двойник на сесиите. */
class FakeSessionIndex(val registrations: MutableMap<PeerAddress, Int> = HashMap()) : SessionIndex {
    val deleted = ArrayList<PeerAddress>()

    override suspend fun sessionRegistrationId(peer: PeerAddress): Int? = registrations[peer]

    override suspend fun deleteSession(peer: PeerAddress) {
        registrations.remove(peer)
        deleted += peer
    }
}
