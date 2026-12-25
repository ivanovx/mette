package org.mette.protocol.domain.trust

import org.mette.protocol.InternalMetteApi
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError

/** Кога сменена идентичност на peer може да се приеме. Чисто правило: не чете и не пише състояние. */
@InternalMetteApi
public class IdentityChangeRules(private val policy: IdentityChangePolicy) {
    /** Нова идентичност може да се приеме само с изрична политика и НИКОГА за собствения акаунт — нея я знаем. */
    public fun mayChangeIdentity(peer: PeerAddress, local: PeerAddress): Boolean =
        policy == IdentityChangePolicy.ALLOW_WITH_FLAG && peer.userId != local.userId

    public fun requireAcceptable(trust: TrustDecision, peer: PeerAddress, local: PeerAddress) {
        if (trust == TrustDecision.UNTRUSTED_CHANGED_KEY && !mayChangeIdentity(peer, local)) {
            throw ProtocolError.UntrustedIdentity()
        }
    }
}
