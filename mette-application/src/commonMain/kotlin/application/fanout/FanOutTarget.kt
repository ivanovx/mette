package org.mette.protocol.application.fanout

import org.mette.protocol.PeerAddress

public class FanOutTarget(
    public val address: PeerAddress,
    public val registrationId: Int,
    public val role: FanOutRole,
    public val status: TargetSessionStatus,
)
