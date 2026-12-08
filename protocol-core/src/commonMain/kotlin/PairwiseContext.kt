package org.mette.protocol

import org.mette.crypto.PublicKeyBytes

/**
 * Контекст на двустранна сесия. Посоката е значима; идентичностните ключове са част от AD.
 */
public class PairwiseContext(
    public val sender: PeerAddress,
    public val recipient: PeerAddress,
    public val senderIdentityKey: PublicKeyBytes,
    public val recipientIdentityKey: PublicKeyBytes,
)
