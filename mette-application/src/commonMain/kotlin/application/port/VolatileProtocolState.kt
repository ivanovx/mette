package org.mette.protocol.application.port

import org.mette.protocol.InternalMetteApi
import org.mette.protocol.domain.handshake.HandshakeKeys

/**
 * Стор, който държи състоянието само в паметта: срив губи всичко, затова не е нужна обща транзакция между сторовете.
 * Engine-ът приема нетранзакционни стореве само когато ВСИЧКИ са такива; трайни адаптери без обща транзакция
 * се отказват.
 *
 * Изисква [InternalMetteApi]: трайна имплементация, обявена за „volatile“, би заобиколила изискването за атомарност.
 */
@InternalMetteApi
public interface VolatileProtocolState

/** [PreKeyRepository] само в паметта: консумира prekey-ите на приет handshake без обща транзакция. */
@InternalMetteApi
public interface VolatilePreKeyRepository : PreKeyRepository, VolatileProtocolState {
    public suspend fun acceptHandshake(keys: HandshakeKeys)
}
