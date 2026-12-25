package org.mette.protocol.domain.account

import org.mette.crypto.PublicKeyBytes

/**
 * Публичната идентичност на едно УСТРОЙСТВО: [signingKey] (Ed25519) подписва prekeys и PreKeyMessage, [dhKey]
 * (X25519) участва в X3DH. Идентичността на потребителя е [AccountPublicKey].
 */
public class IdentityPublicKeys(
    public val signingKey: PublicKeyBytes,
    public val dhKey: PublicKeyBytes,
) {
    override fun equals(other: Any?): Boolean =
        other is IdentityPublicKeys && signingKey == other.signingKey && dhKey == other.dhKey

    override fun hashCode(): Int = 31 * signingKey.hashCode() + dhKey.hashCode()

    override fun toString(): String = "IdentityPublicKeys(signing=$signingKey, dh=$dhKey)"
}
