package org.mette.protocol

import org.mette.protocol.domain.trust.TrustDecision

/** Резултат от [ProtocolEngine.receive]. */
public class ReceivedMessage(
    public val plaintext: ByteArray,
    /**
     * Решението за доверие, ако съобщението е започнало НОВА сесия; `null` при съобщение от вече установена сесия.
     * [TrustDecision.UNTRUSTED_CHANGED_KEY] означава, че идентичността е сменена — покажи предупреждение.
     */
    public val newSessionTrust: TrustDecision?,
)
