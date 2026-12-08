package org.mette.protocol

public class ValidatedPreKeyBundle(
    public val bundle: PreKeyBundle,
    public val trust: TrustDecision,
)
