package org.mette.protocol.domain.trust

import org.mette.protocol.wire.PreKeyBundle

public class ValidatedPreKeyBundle(
    public val bundle: PreKeyBundle,
    public val trust: TrustDecision,
)
