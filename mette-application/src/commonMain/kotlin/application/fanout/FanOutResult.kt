package org.mette.protocol.application.fanout

import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError

public class FanOutResult<T>(
    public val successes: Map<PeerAddress, T>,
    public val failures: Map<PeerAddress, ProtocolError>,
) {
    public val isComplete: Boolean get() = failures.isEmpty()
}
