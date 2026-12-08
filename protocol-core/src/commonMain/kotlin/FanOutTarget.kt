package org.mette.protocol

public class FanOutTarget(
    public val address: PeerAddress,
    public val registrationId: Int,
    public val role: FanOutRole,
    public val status: TargetSessionStatus,
)
