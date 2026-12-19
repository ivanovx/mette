package org.mette.protocol.domain.session

import org.mette.crypto.CryptoException
import org.mette.crypto.CryptoSuite
import org.mette.crypto.MlKem768
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SecretBytes
import org.mette.protocol.MessageCipher
import org.mette.protocol.PairwiseContext
import org.mette.protocol.PeerAddress
import org.mette.protocol.PostQuantumHeader
import org.mette.protocol.PostQuantumRatchet
import org.mette.protocol.ProtocolError
import org.mette.protocol.ProtocolLimits
import org.mette.protocol.RatchetChain
import org.mette.protocol.RatchetKdf
import org.mette.protocol.SessionState
import org.mette.protocol.SkippedKeyCache
import org.mette.protocol.WirePacket

/** Double Ratchet стъпките; V1 и V3 сесиите се различават по KDF домейна и по ML-KEM ratchet-а. */
internal class SessionRatchetService(
    private val suite: CryptoSuite,
    private val skippedKeys: SkippedKeyCache,
    private val limits: ProtocolLimits,
) {
    private val kdfV1 = RatchetKdf(suite.kdf, ProtocolVersion.V1)
    private val kdfV3 = RatchetKdf(suite.kdf, ProtocolVersion.V3)
    private val cipherV1 = MessageCipher(suite, kdfV1)
    private val cipherV3 = MessageCipher(suite, kdfV3)

    /** KDF за сесия с [SessionState.version] = [version]. */
    fun kdf(version: Int): RatchetKdf = if (version == ProtocolVersion.V3) kdfV3 else kdfV1

    private fun cipher(version: Int): MessageCipher = if (version == ProtocolVersion.V3) cipherV3 else cipherV1

    fun encrypt(
        session: SessionState,
        plaintext: ByteArray,
        context: PairwiseContext,
        appContext: ByteArray,
    ): WirePacket {
        val chain = checkNotNull(session.sendChain) { "session has no sending chain" }
        return cipher(session.version).seal(
            chain.step(kdf(session.version)),
            session.dhSelf.publicKey,
            session.previousSendChainLength,
            plaintext,
            context,
            appContext,
            session.postQuantum?.header ?: PostQuantumHeader.EMPTY,
        )
    }

    suspend fun decrypt(
        local: PeerAddress,
        session: SessionState,
        packet: WirePacket,
        appContext: ByteArray,
    ): SessionOutcome {
        if (packet.version != session.version) throw ProtocolError.AeadAuthenticationFailed() // пакет за друга сесия
        val kdf = kdf(session.version)
        val cipher = cipher(session.version)
        val context = PairwiseContext(session.remote, local, session.remoteIdentityDhKey, session.localIdentityDhKey)
        val keyId = packet.ratchetKey.copyBytes()

        val cached = skippedKeys.get(session.sessionId, keyId, packet.counter)
        if (cached != null) {
            try {
                val plaintext = cipher.open(cached, packet, context, appContext)
                return SessionOutcome(plaintext, null, emptyList(), ConsumedKey(session.sessionId, keyId, packet.counter))
            } finally {
                cached.wipe()
            }
        }

        val work = session.copy()
        val skipped = ArrayList<SkippedEntry>()
        try {
            val newRemoteKey = work.recvChain == null || work.dhRemote != packet.ratchetKey
            if (newRemoteKey) advanceReceivingRatchet(work, packet, skipped)
            val chain = checkNotNull(work.recvChain)
            val advance = chain.advanceTo(packet.counter, limits.maxSkippedMessagesPerChain, kdf)
            var committed = false
            try {
                val plaintext = cipher.open(advance.message.seed, packet, context, appContext)
                if (newRemoteKey) advanceSendingRatchet(work, packet.ratchetKey)
                advance.skipped.forEach { skipped += SkippedEntry(keyId, it.number, it.seed) }
                chain.close()
                work.recvChain = advance.chainAfter
                advance.message.seed.wipe()
                work.pending = null
                committed = true
                return SessionOutcome(plaintext, work, skipped, null)
            } finally {
                if (!committed) advance.close()
            }
        } catch (e: CryptoException.InvalidPublicKey) {
            work.close()
            skipped.forEach { it.seed.wipe() }
            throw ProtocolError.InvalidPublicKey(e)
        } catch (t: Throwable) {
            work.close()
            skipped.forEach { it.seed.wipe() }
            throw t
        }
    }

    private fun advanceReceivingRatchet(work: SessionState, packet: WirePacket, skipped: MutableList<SkippedEntry>) {
        val oldRemote = work.dhRemote
        val oldChain = work.recvChain
        if (oldChain != null) {
            val oldKeyId = checkNotNull(oldRemote).copyBytes()
            val skip = oldChain.skipTo(packet.previousCounter, limits.maxSkippedMessagesPerChain, kdf(work.version))
            skip.skipped.forEach { skipped += SkippedEntry(oldKeyId, it.number, it.seed) }
            oldChain.close()
            work.recvChain = skip.chainAfter
        }

        work.dhRemote = packet.ratchetKey

        val step = suite.keyAgreement.agree(work.dhSelf.privateKey, packet.ratchetKey).use { dh ->
            receivingRootStep(work, packet.postQuantum, dh)
        }
        work.rootKey.wipe()
        work.rootKey = step.rootKey
        work.recvChain?.close()
        work.recvChain = RatchetChain(step.chainKey, 0)
    }

    /**
     * Изпращащата половина на DH ratchet стъпката: нов ключ и нова верига. Не е нужна за дешифриране, затова се
     * прави едва след успешна автентикация — подправен пакет не струва генериране на ключ и втори DH.
     */
    private fun advanceSendingRatchet(work: SessionState, remoteKey: PublicKeyBytes) {
        val fresh = suite.keyAgreement.generateKeyPair()
        val step = try {
            suite.keyAgreement.agree(fresh.privateKey, remoteKey).use { sendingRootStep(work, it) }
        } catch (t: Throwable) {
            fresh.close()
            throw t
        }
        work.previousSendChainLength = work.sendChain?.counter ?: 0L
        work.rootKey.wipe()
        work.rootKey = step.rootKey
        work.dhSelf.close()
        work.dhSelf = fresh
        work.sendChain?.close()
        work.sendChain = RatchetChain(step.chainKey, 0)
    }

    // ---------------------------------------------------------------- ML-KEM ratchet (V3)

    /**
     * Насрещната страна капсулира към обявения ни ключ в ПЪРВАТА си следваща верига, затова шифротекст има точно
     * когато чакаме такъв; всяко друго съчетание е подправено.
     */
    private fun receivingRootStep(work: SessionState, header: PostQuantumHeader, dh: SecretBytes): RatchetKdf.RootStep {
        val kdf = kdf(work.version)
        val state = work.postQuantum ?: return kdf.rootStep(work.rootKey, dh)
        val selfKey = state.selfKey
        val ciphertext = header.ciphertextBytes
        if ((selfKey == null) != (ciphertext == null)) throw ProtocolError.AeadAuthenticationFailed()
        val step = if (selfKey == null || ciphertext == null) {
            kdf.rootStep(work.rootKey, dh)
        } else {
            mlKem().decapsulate(ciphertext, selfKey.privateKey).use { kem ->
                kdf.hybridRootStep(work.rootKey, dh, kem, selfKey.publicKey, ciphertext)
            }
        }
        selfKey?.close()
        work.postQuantum =
            PostQuantumRatchet(state.header, null, header.publicKey ?: state.remoteKey, state.chainsSinceKey)
        return step
    }

    /** Капсулира към последния получен ключ и периодично обявява нов наш. */
    private fun sendingRootStep(work: SessionState, dh: SecretBytes): RatchetKdf.RootStep {
        val kdf = kdf(work.version)
        val state = work.postQuantum ?: return kdf.rootStep(work.rootKey, dh)
        val remoteKey = state.remoteKey
        val encapsulation = remoteKey?.let { mlKem().encapsulate(it) }
        val advertise = state.selfKey == null && state.chainsSinceKey + 1 >= limits.postQuantumRatchetInterval
        val newKey = try {
            if (advertise) mlKem().generateKeyPair() else null
        } catch (t: Throwable) {
            encapsulation?.sharedSecret?.wipe()
            throw t
        }
        val step = try {
            if (remoteKey == null || encapsulation == null) {
                kdf.rootStep(work.rootKey, dh)
            } else {
                kdf.hybridRootStep(work.rootKey, dh, encapsulation.sharedSecret, remoteKey, encapsulation.ciphertext)
            }
        } catch (t: Throwable) {
            newKey?.close()
            throw t
        } finally {
            encapsulation?.sharedSecret?.wipe()
        }
        work.postQuantum = PostQuantumRatchet(
            header = PostQuantumHeader(newKey?.publicKey, encapsulation?.ciphertext),
            selfKey = newKey ?: state.selfKey,
            remoteKey = null,
            chainsSinceKey = if (advertise) 0 else state.chainsSinceKey + 1,
        )
        return step
    }

    private fun mlKem(): MlKem768 = suite.mlKem768 ?: throw ProtocolError.PostQuantumUnavailable()
}
