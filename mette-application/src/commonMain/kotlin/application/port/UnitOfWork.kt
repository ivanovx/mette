package org.mette.protocol.application.port

import org.mette.protocol.PeerAddress
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.handshake.HandshakeKeys
import org.mette.protocol.domain.session.SessionRecord
import org.mette.protocol.domain.session.SkippedKeyPut
import org.mette.protocol.domain.session.SkippedKeyRef

/**
 * Една трайна транзакция над протоколното състояние: сесии, пропуснати ключове, prekey-и, доверие, outbox и inbox.
 * Engine-ът записва всяка стъпка, която трябва да оцелее при срив, през [transaction]; правилата (какво и кога се
 * записва) са в приложението, адаптерът само чете и пише.
 */
public interface UnitOfWork {
    /**
     * Дали записите на [repository] минават през транзакциите на този unit of work (същото трайно хранилище).
     * Engine-ът отказва с [org.mette.protocol.ProtocolError.AtomicStorageRequired], ако някой от неговите
     * репозиторита не е такъв: иначе част от състоянието би се записала извън транзакцията.
     */
    public fun manages(repository: Any): Boolean

    /**
     * Изпълнява [block] атомарно: ако завърши, всичките му записи се прилагат; ако хвърли, нито един. Блокът е
     * синхронен, затова в транзакцията не може да има мрежа, ключалки или друго чакане. Транзакциите се сериализират.
     */
    public suspend fun <T> transaction(block: (ProtocolTransaction) -> T): T
}

/** Операциите, достъпни в една транзакция на [UnitOfWork]. Обектът е валиден само докато блокът работи. */
public interface ProtocolTransaction {
    public fun saveSession(peer: PeerAddress, record: SessionRecord)

    /** Първо премахва [remove], после записва [put] (с ограничението за брой на кеша). */
    public fun applySkippedKeys(put: List<SkippedKeyPut>, remove: List<SkippedKeyRef>)

    /**
     * Консумира еднократните prekey-и на приет handshake. Ако няма такива ([HandshakeKeys.needsReplayRecord]),
     * запомня базовия ключ, докато signed prekey-ят съществува, и хвърля
     * [org.mette.protocol.ProtocolError.ReplayDetected] при повторение.
     */
    public fun acceptHandshake(keys: HandshakeKeys)

    /** Запазената идентичност на друг потребител или `null`. Собствената идентичност не се пази тук. */
    public fun remoteIdentity(userId: String): IdentityPublicKeys?

    public fun recordRemoteIdentity(userId: String, identity: IdentityPublicKeys)

    /** Шифротекстове, върнати от `encryptForOutbox`. */
    public val outbox: DeliveryRecords

    /** Plaintext-и, върнати от `decryptToInbox`. */
    public val inbox: DeliveryRecords
}

/** Записи за идемпотентна доставка по peer и ID на приложното съобщение (outbox или inbox). */
public interface DeliveryRecords {
    public fun load(peer: PeerAddress, messageId: String): StoredProtocolDelivery?

    /** Записва или заменя записа; адаптерът пази собствено копие. */
    public fun store(peer: PeerAddress, messageId: String, delivery: StoredProtocolDelivery)

    public fun delete(peer: PeerAddress, messageId: String)
}
