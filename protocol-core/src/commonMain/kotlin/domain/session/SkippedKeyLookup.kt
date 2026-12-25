package org.mette.protocol.domain.session

import org.mette.crypto.SecretBytes

/**
 * Какво ratchet-ът чете от пропуснатите ключове. Само четене: изтриването и записът минават през транзакцията
 * след успешен AEAD, никога оттук.
 */
public interface SkippedKeyLookup {
    /** Връща КОПИЕ на ключа (или null); не го премахва. */
    public suspend fun get(scopeId: String, keyId: ByteArray, counter: Long): SecretBytes?
}
