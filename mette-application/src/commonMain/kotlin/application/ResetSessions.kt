package org.mette.protocol.application

import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.domain.account.IdentityPublicKeys

/** Изтриване на сесии и приемане на нова идентичност на peer (което ги изтрива първо). */
internal class ResetSessions(private val context: EngineContext) {
    /**
     * Изтрива всички сесии към [peer] (и пропуснатите им ключове). Следващото съобщение изисква нова сесия.
     * Не пипа доверието към идентичността.
     */
    suspend fun reset(peer: PeerAddress) {
        context.withPeerLock(peer) {
            val record = try {
                context.sessions.load(peer)
            } catch (e: ProtocolError.StorageError) {
                null // повреден запис: пак го изтриваме
            }
            if (record != null) {
                try {
                    (listOf(record.current) + record.previous).forEach { context.skippedKeys.clearScope(it.sessionId) }
                } finally {
                    record.close()
                }
            }
            context.sessions.remove(peer)
        }
    }

    /**
     * Нулира сесиите към [devices] (старите са вързани към стария ключ) и чак тогава записва новата идентичност.
     * При срив по средата следващият опит отново пита потребителя — безопасно.
     */
    suspend fun acceptIdentityChange(userId: String, identity: IdentityPublicKeys, devices: List<PeerAddress>) {
        require(devices.all { it.userId == userId }) { "all devices must belong to $userId" }
        devices.forEach { reset(it) }
        context.identities.recordIdentity(userId, identity)
    }
}
