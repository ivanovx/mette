package org.mette.protocol

import org.mette.crypto.CryptoSuite
import org.mette.protocol.application.AcceptPreKeyMessage
import org.mette.protocol.application.DeliveryLedger
import org.mette.protocol.application.EngineContext
import org.mette.protocol.application.EstablishSession
import org.mette.protocol.application.MutexLockManager
import org.mette.protocol.application.ReceiveMessage
import org.mette.protocol.application.ResetSessions
import org.mette.protocol.application.SendMessage
import org.mette.protocol.application.SessionCommitter
import org.mette.protocol.application.port.Clock
import org.mette.protocol.application.port.IdentityRepository
import org.mette.protocol.application.port.LockManager
import org.mette.protocol.application.port.PreKeyRepository
import org.mette.protocol.application.port.SessionIndex
import org.mette.protocol.application.port.SessionRepository
import org.mette.protocol.application.port.SkippedKeyCache
import org.mette.protocol.application.port.StoredProtocolDelivery
import org.mette.protocol.application.port.UnitOfWork
import org.mette.protocol.domain.account.IdentityPublicKeys
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.trust.BundlePolicy

/**
 * Фасада над use case-ите в `org.mette.protocol.application` (X3DH/PQXDH + Double Ratchet върху стореве).
 * Правила, които държат протокола безопасен:
 *
 *  - **Authenticate before commit:** всичко се смята върху копие; състоянието се записва едва след успешен AEAD.
 *    Грешен/подправен пакет не променя нищо — нито сесията, нито кеша, нито one-time prekey-ите.
 *  - **Persist before release:** при шифроване напредналото състояние се записва ПРЕДИ шифрованото съобщение да
 *    бъде върнато (срив може да изгуби номер, но никога не повтаря ключ).
 *  - **Persist before release:** първоначално съобщение се приема само през обща транзакция, която записва
 *    сесията, пропуснатите ключове, консумирането на prekey и доверието заедно.
 *  - Операциите по един peer се сериализират от [LockManager].
 *
 * Трайните стореве записват през [unitOfWork], който трябва да обхваща всички подадени репозиторита; без него
 * engine-ът работи само със стореве в паметта. Иначе операциите, които пишат, се отказват с
 * [ProtocolError.AtomicStorageRequired], преди да променят състояние. Outbox/inbox изискват [unitOfWork].
 */
public class ProtocolEngine(
    suite: CryptoSuite,
    identities: IdentityRepository,
    preKeys: PreKeyRepository,
    private val sessions: SessionRepository,
    skippedKeys: SkippedKeyCache,
    clock: Clock,
    unitOfWork: UnitOfWork? = null,
    locks: LockManager = MutexLockManager(),
    limits: ProtocolLimits = ProtocolLimits.DEFAULT,
    bundlePolicy: BundlePolicy = BundlePolicy(),
) : SessionIndex {
    private val context = EngineContext(
        suite, identities, preKeys, sessions, skippedKeys, clock, locks, limits, bundlePolicy, unitOfWork,
    )
    private val ledger = DeliveryLedger(context)
    private val committer = SessionCommitter(context)
    private val establish = EstablishSession(context)
    private val send = SendMessage(context, ledger)
    private val receiveMessage = ReceiveMessage(context, ledger, committer, AcceptPreKeyMessage(context, committer))
    private val resets = ResetSessions(context)

    override suspend fun sessionRegistrationId(peer: PeerAddress): Int? = sessions.sessionRegistrationId(peer)

    /** Като [resetSession]. */
    override suspend fun deleteSession(peer: PeerAddress): Unit = resetSession(peer)

    /**
     * [SessionState.version] на текущата сесия или `null`. Съществуваща сесия никога не сменя версията си: за да получи
     * защитите на V3, тя трябва да се замени с нов [establishSession], щом отсрещната страна публикува V3 bundle.
     */
    public suspend fun sessionVersion(peer: PeerAddress): Int? =
        sessions.load(peer)?.let { record -> record.current.version.also { record.close() } }

    public suspend fun hasSession(peer: PeerAddress): Boolean = sessions.sessionRegistrationId(peer) != null

    /**
     * Инициаторска страна: валидира bundle-а (§6.2), прави X3DH и създава сесия. Първото съобщение към [peer]
     * ще бъде [PreKeyMessage]. Съществуваща сесия се архивира, не се губи.
     */
    public suspend fun establishSession(peer: PeerAddress, bundle: PreKeyBundle): EstablishedSession =
        establish(peer, bundle)

    public suspend fun acknowledgeOutgoing(peer: PeerAddress, messageId: String): Unit =
        ledger.acknowledgeOutgoing(peer, messageId)

    public suspend fun loadOutgoing(peer: PeerAddress, messageId: String): StoredProtocolDelivery? =
        ledger.loadOutgoing(peer, messageId)

    public suspend fun forgetAcknowledgedOutgoing(peer: PeerAddress, messageId: String): Unit =
        ledger.forgetAcknowledgedOutgoing(peer, messageId)

    public suspend fun acknowledgeIncoming(peer: PeerAddress, messageId: String): Unit =
        ledger.acknowledgeIncoming(peer, messageId)

    public suspend fun loadIncoming(peer: PeerAddress, messageId: String): StoredProtocolDelivery? =
        ledger.loadIncoming(peer, messageId)

    public suspend fun forgetAcknowledgedIncoming(peer: PeerAddress, messageId: String): Unit =
        ledger.forgetAcknowledgedIncoming(peer, messageId)

    /**
     * Изтрива всички сесии към [peer] (и пропуснатите им ключове). Следващото съобщение изисква нов [establishSession].
     * Ползва се при повредено състояние, смяна на идентичност или ръчен ресет. Не пипа доверието към идентичността.
     */
    public suspend fun resetSession(peer: PeerAddress): Unit = resets.reset(peer)

    /**
     * Потребителят потвърди НОВАТА идентичност на [userId] (след [ProtocolError.UntrustedIdentity] или предупреждение
     * [TrustDecision.UNTRUSTED_CHANGED_KEY]): нулира сесиите към [devices] (старите са вързани към стария ключ) и чак
     * тогава записва новата идентичност. При срив по средата следващият опит отново пита потребителя — безопасно.
     */
    public suspend fun acceptIdentityChange(userId: String, identity: IdentityPublicKeys, devices: List<PeerAddress>): Unit =
        resets.acceptIdentityChange(userId, identity, devices)

    public suspend fun encrypt(peer: PeerAddress, plaintext: ByteArray, appContext: ByteArray = ByteArray(0)): ByteArray =
        send.encrypt(peer, plaintext, appContext)

    /**
     * Encrypts once for a durable outbox. Repeating the same peer/message ID and plaintext returns the stored
     * ciphertext without advancing the ratchet; reusing the ID for different plaintext fails.
     */
    public suspend fun encryptForOutbox(
        peer: PeerAddress,
        messageId: String,
        plaintext: ByteArray,
        appContext: ByteArray = ByteArray(0),
    ): ByteArray = send.encryptForOutbox(peer, messageId, plaintext, appContext)

    /**
     * Приема обикновено съобщение или [PreKeyMessage]. [from] идва от транспорта; той е вързан в AAD, така че
     * подменен подател дава грешка на автентикацията. Връща plaintext или хвърля [ProtocolError].
     *
     * Този метод няма как да съобщи за сменена идентичност, затова и при [IdentityChangePolicy.ALLOW_WITH_FLAG] тя дава
     * [ProtocolError.UntrustedIdentity], без да променя нищо. Ползвай [receive], за да я приемеш с предупреждение, или
     * [acceptIdentityChange] и повтори.
     */
    public suspend fun decrypt(from: PeerAddress, packet: ByteArray, appContext: ByteArray = ByteArray(0)): ByteArray =
        receiveMessage.decrypt(from, packet, appContext)

    /** Като [decrypt], но връща и решението за доверие, когато съобщението започва нова сесия. */
    public suspend fun receive(
        from: PeerAddress,
        packet: ByteArray,
        appContext: ByteArray = ByteArray(0),
    ): ReceivedMessage = receiveMessage.receive(from, packet, appContext)

    /**
     * Decrypts once into a durable inbox. Repeating the same peer/message ID and packet returns the stored plaintext
     * without advancing the ratchet; acknowledgement retains an ID tombstone until explicitly forgotten.
     * A changed identity always fails with [ProtocolError.UntrustedIdentity], as in [decrypt].
     */
    public suspend fun decryptToInbox(
        from: PeerAddress,
        messageId: String,
        packet: ByteArray,
        appContext: ByteArray = ByteArray(0),
    ): ByteArray = receiveMessage.decryptToInbox(from, messageId, packet, appContext)
}
