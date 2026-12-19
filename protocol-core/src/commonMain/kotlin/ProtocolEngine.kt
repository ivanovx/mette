package org.mette.protocol

import org.mette.crypto.CryptoException
import org.mette.crypto.CryptoSuite
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.SecretBytes
import org.mette.protocol.domain.handshake.X3dh
import org.mette.protocol.domain.handshake.PqXdh
import org.mette.protocol.domain.session.SessionOutcome
import org.mette.protocol.domain.session.SessionRatchetService

/**
 * Оркестрира X3DH + Double Ratchet върху стореве. Правила, които държат протокола безопасен:
 *
 *  - **Authenticate before commit:** всичко се смята върху копие; състоянието се записва едва след успешен AEAD.
 *    Грешен/подправен пакет не променя нищо — нито сесията, нито кеша, нито one-time prekey-ите.
 *  - **Persist before release:** при шифроване напредналото състояние се записва ПРЕДИ шифрованото съобщение да
 *    бъде върнато (срив може да изгуби номер, но никога не повтаря ключ).
 *  - **Persist before release:** първоначално съобщение се приема само през обща транзакция, която записва
 *    сесията, пропуснатите ключове, консумирането на prekey и доверието заедно.
 *  - Операциите по един peer се сериализират от [SessionLockManager].
 *
 * Трайните адаптери без обща транзакция отказват тези операции преди да променят състояние.
 */
public class ProtocolEngine(
    private val suite: CryptoSuite,
    private val identities: IdentityKeyStore,
    private val preKeys: PreKeyStore,
    private val sessions: SessionStore,
    private val skippedKeys: SkippedKeyCache,
    private val nowMillis: () -> Long,
    private val locks: SessionLockManager = MutexSessionLockManager(),
    private val limits: ProtocolLimits = ProtocolLimits.DEFAULT,
    private val bundlePolicy: BundlePolicy = BundlePolicy(),
) : SessionIndex {
    private data class OutgoingDelivery(val messageId: String, val requestDigest: ByteArray)

    private data class IncomingDelivery(val messageId: String, val requestDigest: ByteArray)

    private val ratchet = SessionRatchetService(suite, skippedKeys, limits)
    private val x3dh = X3dh(suite)
    private val pqXdh = PqXdh(suite, x3dh)
    private val validator = PreKeyBundleValidator(suite, identities, bundlePolicy)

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
    public suspend fun establishSession(peer: PeerAddress, bundle: PreKeyBundle): EstablishedSession {
        val validated = validator.validate(peer, bundle, nowMillis())
        val local = identities.getLocalAddress()
        requireAcceptable(validated.trust, peer, local)
        val identity = identities.getLocalIdentity()
        val registrationId = identities.getRegistrationId()
        return locks.withSessionLock(lockKey(peer), limits.lockTimeoutMillis) {
            val session = try {
                createInitiatorSession(local, peer, bundle, identity, registrationId)
            } catch (e: CryptoException.InvalidPublicKey) {
                throw ProtocolError.InvalidPublicKey(e)
            }
            val existing = sessions.load(peer)
            val record = existing?.withNewCurrent(session, limits.maxArchivedSessions) ?: SessionRecord(session)
            try {
                if (validated.trust != TrustDecision.TRUSTED && peer.userId != local.userId) {
                    identities.recordIdentityIfAccepted(
                        peer.userId,
                        IdentityPublicKeys(bundle.identitySigningKey, bundle.identityDhKey),
                        mayChangeIdentity(peer, local),
                    )
                }
                sessions.saveAtomic(peer, record)
            } finally {
                record.close()
                existing?.close()
            }
            EstablishedSession(session.sessionId, validated.trust)
        }
    }

    public suspend fun acknowledgeOutgoing(peer: PeerAddress, messageId: String) {
        ProtocolDeliveryIds.validate(messageId)
        deliveryStore().acknowledgeOutgoing(peer, messageId)
    }

    public suspend fun loadOutgoing(peer: PeerAddress, messageId: String): StoredProtocolDelivery? {
        ProtocolDeliveryIds.validate(messageId)
        return deliveryStore().loadOutgoing(peer, messageId)
    }

    public suspend fun forgetAcknowledgedOutgoing(peer: PeerAddress, messageId: String) {
        ProtocolDeliveryIds.validate(messageId)
        deliveryStore().forgetAcknowledgedOutgoing(peer, messageId)
    }

    public suspend fun acknowledgeIncoming(peer: PeerAddress, messageId: String) {
        ProtocolDeliveryIds.validate(messageId)
        deliveryStore().acknowledgeIncoming(peer, messageId)
    }

    public suspend fun loadIncoming(peer: PeerAddress, messageId: String): StoredProtocolDelivery? {
        ProtocolDeliveryIds.validate(messageId)
        return deliveryStore().loadIncoming(peer, messageId)
    }

    public suspend fun forgetAcknowledgedIncoming(peer: PeerAddress, messageId: String) {
        ProtocolDeliveryIds.validate(messageId)
        deliveryStore().forgetAcknowledgedIncoming(peer, messageId)
    }

    /**
     * Изтрива всички сесии към [peer] (и пропуснатите им ключове). Следващото съобщение изисква нов [establishSession].
     * Ползва се при повредено състояние, смяна на идентичност или ръчен ресет. Не пипа доверието към идентичността.
     */
    public suspend fun resetSession(peer: PeerAddress) {
        locks.withSessionLock(lockKey(peer), limits.lockTimeoutMillis) {
            val record = try {
                sessions.load(peer)
            } catch (e: ProtocolError.StorageError) {
                null // повреден запис: пак го изтриваме
            }
            if (record != null) {
                try {
                    (listOf(record.current) + record.previous).forEach { skippedKeys.clearScope(it.sessionId) }
                } finally {
                    record.close()
                }
            }
            sessions.remove(peer)
        }
    }

    /**
     * Потребителят потвърди НОВАТА идентичност на [userId] (след [ProtocolError.UntrustedIdentity] или предупреждение
     * [TrustDecision.UNTRUSTED_CHANGED_KEY]): нулира сесиите към [devices] (старите са вързани към стария ключ) и чак
     * тогава записва новата идентичност. При срив по средата следващият опит отново пита потребителя — безопасно.
     */
    public suspend fun acceptIdentityChange(userId: String, identity: IdentityPublicKeys, devices: List<PeerAddress>) {
        require(devices.all { it.userId == userId }) { "all devices must belong to $userId" }
        devices.forEach { resetSession(it) }
        identities.recordIdentity(userId, identity)
    }

    public suspend fun encrypt(peer: PeerAddress, plaintext: ByteArray, appContext: ByteArray = ByteArray(0)): ByteArray {
        val local = identities.getLocalAddress()
        return locks.withSessionLock(lockKey(peer), limits.lockTimeoutMillis) {
            encryptLocked(local, peer, plaintext, appContext)
        }
    }

    /**
     * Encrypts once for a durable outbox. Repeating the same peer/message ID and plaintext returns the stored
     * ciphertext without advancing the ratchet; reusing the ID for different plaintext fails.
     */
    public suspend fun encryptForOutbox(
        peer: PeerAddress,
        messageId: String,
        plaintext: ByteArray,
        appContext: ByteArray = ByteArray(0),
    ): ByteArray {
        ProtocolDeliveryIds.validate(messageId)
        val deliveryStore = sessions as? TransactionalDeliverySessionStore
            ?: throw ProtocolError.AtomicStorageRequired()
        val digest = deliveryRequestDigest(plaintext, appContext)
        try {
            val local = identities.getLocalAddress()
            return locks.withSessionLock(lockKey(peer), limits.lockTimeoutMillis) {
                deliveryStore.loadOutgoing(peer, messageId)?.let { existing ->
                    return@withSessionLock deliveryPayload(existing, digest)
                }
                encryptLocked(local, peer, plaintext, appContext, OutgoingDelivery(messageId, digest))
            }
        } finally {
            digest.fill(0)
        }
    }

    /**
     * Приема обикновено съобщение или [PreKeyMessage]. [from] идва от транспорта; той е вързан в AAD, така че
     * подменен подател дава грешка на автентикацията. Връща plaintext или хвърля [ProtocolError].
     *
     * Този метод няма как да съобщи за сменена идентичност, затова и при [IdentityChangePolicy.ALLOW_WITH_FLAG] тя дава
     * [ProtocolError.UntrustedIdentity], без да променя нищо. Ползвай [receive], за да я приемеш с предупреждение, или
     * [acceptIdentityChange] и повтори.
     */
    public suspend fun decrypt(from: PeerAddress, packet: ByteArray, appContext: ByteArray = ByteArray(0)): ByteArray =
        when (val inbound = InboundPacket.decode(packet, limits)) {
            is InboundPacket.Message -> decryptMessage(from, inbound.packet, appContext)
            is InboundPacket.PreKey -> decryptPreKey(from, inbound.message, appContext).plaintext
        }

    /** Като [decrypt], но връща и решението за доверие, когато съобщението започва нова сесия. */
    public suspend fun receive(
        from: PeerAddress,
        packet: ByteArray,
        appContext: ByteArray = ByteArray(0),
    ): ReceivedMessage =
        when (val inbound = InboundPacket.decode(packet, limits)) {
            is InboundPacket.Message -> ReceivedMessage(decryptMessage(from, inbound.packet, appContext), null)
            is InboundPacket.PreKey -> decryptPreKey(from, inbound.message, appContext, reportsTrust = true)
        }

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
    ): ByteArray {
        ProtocolDeliveryIds.validate(messageId)
        val deliveryStore = sessions as? TransactionalDeliverySessionStore
            ?: throw ProtocolError.AtomicStorageRequired()
        val digest = deliveryRequestDigest(packet, appContext)
        try {
            val delivery = IncomingDelivery(messageId, digest)
            return when (val inbound = InboundPacket.decode(packet, limits)) {
                is InboundPacket.Message -> decryptMessage(from, inbound.packet, appContext, delivery, deliveryStore)
                is InboundPacket.PreKey -> decryptPreKey(from, inbound.message, appContext, delivery, deliveryStore).plaintext
            }
        } finally {
            digest.fill(0)
        }
    }

    // ---------------------------------------------------------------- encrypt

    private suspend fun encryptLocked(
        local: PeerAddress,
        peer: PeerAddress,
        plaintext: ByteArray,
        appContext: ByteArray,
        delivery: OutgoingDelivery? = null,
    ): ByteArray {
        val record = sessions.load(peer) ?: throw ProtocolError.SessionNotFound()
        try {
            val work = record.current // record е наше частно копие — мутираме на място
            val context = PairwiseContext(local, peer, work.localIdentityDhKey, work.remoteIdentityDhKey)
            val packet = ratchet.encrypt(work, plaintext, context, appContext)
            val bytes = outgoing(local, work, packet)
            if (delivery == null) {
                sessions.saveAtomic(peer, record)
                return bytes
            }
            return deliveryStore().commitOutgoing(peer, record, delivery.messageId, delivery.requestDigest, bytes)
        } finally {
            record.close()
        }
    }

    private suspend fun outgoing(local: PeerAddress, work: SessionState, packet: WirePacket): ByteArray {
        val pending = work.pending ?: return packet.encode()
        val identity = identities.getLocalIdentity()
        return PreKeyMessage(
            pending.handshakeVersion, suite.suiteId, local, pending.registrationId,
            identity.signing.publicKey, identity.dh.publicKey, pending.ephemeralKey,
            pending.signedPreKeyId, pending.oneTimePreKeyId, pending.signature, packet,
            pending.oneTimeMlKemPreKeyId, pending.oneTimeMlKemCiphertext,
        ).encode()
    }

    // ---------------------------------------------------------------- decrypt

    private suspend fun decryptMessage(
        from: PeerAddress,
        packet: WirePacket,
        appContext: ByteArray,
        delivery: IncomingDelivery? = null,
        deliveryStore: TransactionalDeliverySessionStore? = null,
    ): ByteArray {
        if (packet.suiteId != suite.suiteId) throw ProtocolError.MalformedPacket()
        val local = identities.getLocalAddress()
        return locks.withSessionLock(lockKey(from), limits.lockTimeoutMillis) {
            if (delivery != null) {
                val existing = checkNotNull(deliveryStore).loadIncoming(from, delivery.messageId)
                if (existing != null) return@withSessionLock deliveryPayload(existing, delivery.requestDigest)
            }
            val record = sessions.load(from) ?: throw ProtocolError.SessionNotFound()
            try {
                decryptAndCommit(local, from, record, packet, appContext, delivery)
            } finally {
                record.close()
            }
        }
    }

    private suspend fun decryptPreKey(
        from: PeerAddress,
        message: PreKeyMessage,
        appContext: ByteArray,
        delivery: IncomingDelivery? = null,
        deliveryStore: TransactionalDeliverySessionStore? = null,
        reportsTrust: Boolean = false,
    ): ReceivedMessage {
        if (message.suiteId != suite.suiteId) throw ProtocolError.MalformedPacket()
        if (message.sender != from) throw ProtocolError.HandshakeFailed()
        if (bundlePolicy.requirePostQuantum && message.version == ProtocolVersion.V1) {
            throw ProtocolError.PostQuantumUnavailable()
        }
        val local = identities.getLocalAddress()
        return locks.withSessionLock(lockKey(from), limits.lockTimeoutMillis) {
            if (delivery != null) {
                val existingDelivery = checkNotNull(deliveryStore).loadIncoming(from, delivery.messageId)
                if (existingDelivery != null) {
                    return@withSessionLock ReceivedMessage(deliveryPayload(existingDelivery, delivery.requestDigest), null)
                }
            }
            val existing = sessions.load(from)
            try {
                if (existing != null && existing.hasBaseKey(message.ephemeralKey)) {
                    // повторно доставено първо съобщение на вече установена сесия: обикновен път, без нов X3DH
                    ReceivedMessage(decryptAndCommit(local, from, existing, message.inner, appContext, delivery), null)
                } else {
                    withPreKeyLocks(message) {
                        acceptNewSession(local, from, existing, message, appContext, delivery, reportsTrust)
                    }
                }
            } finally {
                existing?.close()
            }
        }
    }

    /** Пробва текущата сесия, после архивираните; първата успешна се записва и става текуща. */
    private suspend fun decryptAndCommit(
        local: PeerAddress,
        from: PeerAddress,
        record: SessionRecord,
        packet: WirePacket,
        appContext: ByteArray,
        delivery: IncomingDelivery? = null,
    ): ByteArray {
        val candidates = listOf(record.current) + record.previous
        var firstError: ProtocolError? = null
        for ((index, candidate) in candidates.withIndex()) {
            val outcome = try {
                ratchet.decrypt(local, candidate, packet, appContext)
            } catch (e: ProtocolError) {
                if (firstError == null) firstError = e
                continue
            }
            try {
                commit(from, record, index, candidate.sessionId, outcome, delivery)
                return outcome.plaintext
            } finally {
                outcome.close()
            }
        }
        throw checkNotNull(firstError)
    }

    private suspend fun commit(
        peer: PeerAddress,
        record: SessionRecord,
        index: Int,
        sessionId: String,
        outcome: SessionOutcome,
        delivery: IncomingDelivery? = null,
    ) {
        val puts = outcome.skipped.map { SkippedKeyPut(sessionId, it.keyId, it.number, it.seed) }
        val removes = listOfNotNull(outcome.consumed?.let { SkippedKeyRef(it.scope, it.keyId, it.counter) })
        val next = nextRecord(record, index, outcome.newState)
        try {
            if (delivery == null) {
                applyState(peer, next, puts, removes)
            } else {
                deliveryStore().commitIncoming(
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
    private suspend fun applyState(
        peer: PeerAddress,
        record: SessionRecord?,
        puts: List<SkippedKeyPut>,
        removes: List<SkippedKeyRef>,
    ) {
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
        while (archived.size > limits.maxArchivedSessions) archived.removeAt(archived.size - 1).close()
        return SessionRecord(promoted, archived)
    }

    // ---------------------------------------------------------------- X3DH responder

    private suspend fun acceptNewSession(
        local: PeerAddress,
        from: PeerAddress,
        existing: SessionRecord?,
        message: PreKeyMessage,
        appContext: ByteArray,
        delivery: IncomingDelivery?,
        reportsTrust: Boolean,
    ): ReceivedMessage {
        val transactional = sessions as? TransactionalInboundSessionStore
        val volatileInMemory = sessions is InMemorySessionStore &&
            skippedKeys is InMemorySkippedKeyCache &&
            preKeys is InMemoryPreKeyStore &&
            identities is InMemoryIdentityKeyStore
        if (transactional == null && !volatileInMemory) throw ProtocolError.AtomicStorageRequired()

        // 1) подпис на инициатора, вързан към НАШЕТО устройство
        val payload = PreKeyMessage.signedPayload(
            message.sender, local, message.registrationId, message.identitySigningKey, message.identityDhKey,
            message.ephemeralKey, message.signedPreKeyId, message.oneTimePreKeyId,
            message.oneTimeMlKemPreKeyId, message.oneTimeMlKemCiphertext, message.version,
        )
        suite.requireValidSignature(
            message.identitySigningKey, payload, message.signature,
            PreKeyMessage.signingDomain(message.version, message.suiteId),
        )

        // 2) доверие (по потребител); нищо не се записва преди успех
        val remoteKeys = IdentityPublicKeys(message.identitySigningKey, message.identityDhKey)
        val trust = identities.evaluateTrust(from.userId, remoteKeys)
        val allowChangedIdentity = reportsTrust && mayChangeIdentity(from, local)
        if (trust == TrustDecision.UNTRUSTED_CHANGED_KEY && !allowChangedIdentity) throw ProtocolError.UntrustedIdentity()

        // 3-4) нашите prekeys (само четене) и X3DH
        val acquired = ArrayList<AutoCloseable>(3)
        val initial = try {
            respondToHandshake(local, from, message, acquired)
        } finally {
            acquired.forEach { it.close() } // prekey записите са независими копия и не са нужни след X3DH
        }

        // 5) дешифриране на вътрешното съобщение; при грешка нищо не е променено и one-time prekey-ят остава
        val outcome = try {
            ratchet.decrypt(local, initial, message.inner, appContext)
        } finally {
            initial.close()
        }
        try {
            val state = checkNotNull(outcome.newState)
            val puts = outcome.skipped.map { SkippedKeyPut(state.sessionId, it.keyId, it.number, it.seed) }
            val record = existing?.withNewCurrent(state.copy(), limits.maxArchivedSessions) ?: SessionRecord(state.copy())
            val handshake = HandshakeKeys(
                message.signedPreKeyId, message.oneTimePreKeyId, message.oneTimeMlKemPreKeyId, message.ephemeralKey,
            )
            var committedTrust = trust
            try {
                if (transactional != null) {
                    committedTrust = transactional.commitInbound(
                        peer = from,
                        record = record,
                        skippedKeys = puts,
                        preKeys = preKeys,
                        handshake = handshake,
                        identities = identities,
                        remoteUserId = from.userId,
                        remoteIdentity = remoteKeys,
                        allowChangedIdentity = allowChangedIdentity,
                        deliveryMessageId = delivery?.messageId,
                        deliveryRequestDigest = delivery?.requestDigest,
                        deliveryPlaintext = delivery?.let { outcome.plaintext },
                    )
                } else {
                    (preKeys as InMemoryPreKeyStore).acceptHandshake(handshake)
                    if (trust != TrustDecision.TRUSTED && from.userId != local.userId) {
                        committedTrust = identities.recordIdentityIfAccepted(from.userId, remoteKeys, allowChangedIdentity)
                    }
                    applyState(from, record, puts, emptyList())
                }
            } finally {
                record.close()
            }
            return ReceivedMessage(outcome.plaintext, committedTrust)
        } finally {
            outcome.close()
        }
    }

    /** Нова идентичност може да се приеме само с изрична политика и НИКОГА за собствения акаунт — нея я знаем. */
    private fun mayChangeIdentity(peer: PeerAddress, local: PeerAddress): Boolean =
        bundlePolicy.identityChangePolicy == IdentityChangePolicy.ALLOW_WITH_FLAG && peer.userId != local.userId

    private fun requireAcceptable(trust: TrustDecision, peer: PeerAddress, local: PeerAddress) {
        if (trust == TrustDecision.UNTRUSTED_CHANGED_KEY && !mayChangeIdentity(peer, local)) {
            throw ProtocolError.UntrustedIdentity()
        }
    }

    /**
     * Смята началното състояние на отговарящата страна, без да консумира нищо (това става след успешен AEAD).
     * Заредените prekeys се добавят в [acquired]; извикващият ги затваря и при грешка.
     */
    private suspend fun respondToHandshake(
        local: PeerAddress,
        from: PeerAddress,
        message: PreKeyMessage,
        acquired: MutableList<AutoCloseable>,
    ): SessionState {
        val signedPreKey = preKeys.loadSignedPreKey(message.signedPreKeyId) ?: throw ProtocolError.KeyExpiredOrRotated()
        acquired += signedPreKey
        // V3 prekey е подписан само за V3 bundle: друго съчетание значи подправен или остарял handshake
        if ((message.version == ProtocolVersion.V3) != (signedPreKey.lastResortMlKem != null)) throw ProtocolError.HandshakeFailed()
        val oneTimeId = message.oneTimePreKeyId
        val oneTimePreKey = if (oneTimeId == null) null else preKeys.loadOneTimePreKey(oneTimeId) ?: throw ProtocolError.HandshakeFailed()
        oneTimePreKey?.let { acquired += it }
        val oneTimeMlKemId = message.oneTimeMlKemPreKeyId
        val oneTimeMlKemPreKey = if (oneTimeMlKemId == null) null
        else preKeys.loadOneTimeMlKemPreKey(oneTimeMlKemId) ?: throw ProtocolError.HandshakeFailed()
        oneTimeMlKemPreKey?.let { acquired += it }

        val identity = identities.getLocalIdentity()
        val classicalSecret = try {
            x3dh.respond(identity, signedPreKey, oneTimePreKey, message.identityDhKey, message.ephemeralKey)
        } catch (e: CryptoException.InvalidPublicKey) {
            throw ProtocolError.InvalidPublicKey(e)
        }
        val mlKemKeyPair = oneTimeMlKemPreKey?.keyPair ?: signedPreKey.lastResortMlKem?.keyPair
        val mlKemCiphertext = message.oneTimeMlKemCiphertext
        val secret = if (mlKemKeyPair == null || mlKemCiphertext == null) {
            classicalSecret
        } else {
            classicalSecret.use {
                pqXdh.respond(
                    message.version,
                    it,
                    mlKemCiphertext,
                    mlKemKeyPair.privateKey,
                    message.sender,
                    local,
                    message.registrationId,
                    identities.getRegistrationId(),
                    message.identitySigningKey,
                    message.identityDhKey,
                    identity.dh.publicKey,
                    message.ephemeralKey,
                    message.signedPreKeyId,
                    signedPreKey.keyPair.publicKey,
                    oneTimeId,
                    oneTimeMlKemId,
                    mlKemKeyPair.publicKey,
                )
            }
        }
        return SessionState(
            sessionId = newSessionId(),
            remote = from,
            remoteRegistrationId = message.registrationId,
            localIdentityDhKey = identity.dh.publicKey,
            remoteIdentityDhKey = message.identityDhKey,
            baseKey = message.ephemeralKey,
            rootKey = secret,
            dhSelf = KeyPairBytes(signedPreKey.keyPair.privateKey.copy(), signedPreKey.keyPair.publicKey),
            dhRemote = null,
            sendChain = null,
            recvChain = null,
            previousSendChainLength = 0L,
            pending = null,
            // интервалът е „изтекъл“: още първият отговор обявява ML-KEM ключ
            postQuantum = newPostQuantumRatchet(message.version, limits.postQuantumRatchetInterval),
        )
    }

    private fun newPostQuantumRatchet(version: Int, chainsSinceKey: Int): PostQuantumRatchet? =
        if (version == ProtocolVersion.V3) PostQuantumRatchet(PostQuantumHeader.EMPTY, null, null, chainsSinceKey) else null

    private suspend fun <T> withPreKeyLocks(message: PreKeyMessage, block: suspend () -> T): T {
        val keys = buildList {
            message.oneTimePreKeyId?.let { add("one-time-classical:$it") }
            message.oneTimeMlKemPreKeyId?.let { add("one-time-mlkem:$it") }
        }
        suspend fun acquire(index: Int): T =
            if (index == keys.size) block()
            else locks.withSessionLock(keys[index], limits.lockTimeoutMillis) { acquire(index + 1) }
        return acquire(0)
    }

    // ---------------------------------------------------------------- X3DH initiator

    private fun createInitiatorSession(
        local: PeerAddress,
        peer: PeerAddress,
        bundle: PreKeyBundle,
        identity: IdentityKeyPair,
        registrationId: Int,
    ): SessionState {
        val initiationSecret: SecretBytes
        val ephemeral: KeyPairBytes
        val mlKemCiphertext: ByteArray?
        if (bundle.version == ProtocolVersion.V1) {
            val initiation = x3dh.initiate(identity, bundle)
            initiationSecret = initiation.secret
            ephemeral = initiation.ephemeral
            mlKemCiphertext = null
        } else {
            val initiation = pqXdh.initiate(identity, bundle, local, registrationId)
            initiationSecret = initiation.secret
            ephemeral = initiation.ephemeral
            mlKemCiphertext = initiation.mlKemCiphertext
        }
        val ephemeralPublic = ephemeral.publicKey
        ephemeral.close()
        val ratchetKey = try {
            suite.keyAgreement.generateKeyPair()
        } catch (t: Throwable) {
            initiationSecret.wipe()
            throw t
        }
        val step = try {
            val dh = suite.keyAgreement.agree(ratchetKey.privateKey, bundle.signedPreKey)
            try {
                ratchet.kdf(bundle.version).rootStep(initiationSecret, dh)
            } finally {
                dh.wipe()
            }
        } catch (t: Throwable) {
            ratchetKey.close()
            throw t
        } finally {
            initiationSecret.wipe()
        }
        val payload = PreKeyMessage.signedPayload(
            local, peer, registrationId, identity.signing.publicKey, identity.dh.publicKey,
            ephemeralPublic, bundle.signedPreKeyId, bundle.oneTimePreKeyId,
            bundle.oneTimeMlKemPreKeyId, mlKemCiphertext, bundle.version,
        )
        val signature = try {
            suite.signer.sign(
                identity.signing.privateKey, payload, PreKeyMessage.signingDomain(bundle.version, suite.suiteId),
            )
        } catch (t: Throwable) {
            ratchetKey.close()
            step.close()
            throw t
        }
        return SessionState(
            sessionId = newSessionId(),
            remote = peer,
            remoteRegistrationId = bundle.registrationId,
            localIdentityDhKey = identity.dh.publicKey,
            remoteIdentityDhKey = bundle.identityDhKey,
            baseKey = ephemeralPublic,
            rootKey = step.rootKey,
            dhSelf = ratchetKey,
            dhRemote = bundle.signedPreKey,
            sendChain = RatchetChain(step.chainKey, 0),
            recvChain = null,
            previousSendChainLength = 0L,
            pending = PendingPreKey(
                ephemeralPublic, bundle.signedPreKeyId, bundle.oneTimePreKeyId, signature, registrationId,
                bundle.oneTimeMlKemPreKeyId, mlKemCiphertext, bundle.version,
            ),
            postQuantum = newPostQuantumRatchet(bundle.version, chainsSinceKey = 0),
        )
    }

    private fun newSessionId(): String = suite.random.nextBytes(16).toHexString()

    private fun deliveryStore(): TransactionalDeliverySessionStore =
        sessions as? TransactionalDeliverySessionStore ?: throw ProtocolError.AtomicStorageRequired()

    private fun deliveryRequestDigest(payload: ByteArray, appContext: ByteArray): ByteArray {
        val writer = BinaryWriter(8 + payload.size + appContext.size)
        try {
            writer.lengthPrefixed(payload)
            writer.lengthPrefixed(appContext)
            val encoded = writer.toByteArray()
            return try {
                suite.sha512.digest(encoded)
            } finally {
                encoded.fill(0)
            }
        } finally {
            writer.wipe()
        }
    }

    private fun deliveryPayload(delivery: StoredProtocolDelivery, requestDigest: ByteArray): ByteArray {
        try {
            val storedDigest = delivery.requestDigest
            try {
                if (!storedDigest.contentEquals(requestDigest)) throw ProtocolError.DeliveryIdConflict()
            } finally {
                storedDigest.fill(0)
            }
            if (delivery.status == ProtocolDeliveryStatus.ACKNOWLEDGED) {
                throw ProtocolError.DeliveryAlreadyAcknowledged()
            }
            return delivery.payload ?: throw ProtocolError.StorageError()
        } finally {
            delivery.wipe()
        }
    }

    private fun lockKey(peer: PeerAddress): String = "session:$peer"
}
