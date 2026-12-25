package org.mette.protocol.domain.trust

import org.mette.protocol.ProtocolError

public enum class IdentityChangePolicy {
    /** Сменен идентичен ключ => [ProtocolError.UntrustedIdentity]. */
    REJECT,

    /** Връща [TrustDecision.UNTRUSTED_CHANGED_KEY]; извикващият решава. */
    ALLOW_WITH_FLAG,
}
