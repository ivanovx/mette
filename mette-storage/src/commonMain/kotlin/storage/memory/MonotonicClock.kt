package org.mette.protocol.storage.memory

import kotlin.time.TimeSource
import org.mette.protocol.application.port.Clock

internal object MonotonicClock : Clock {
    private val start = TimeSource.Monotonic.markNow()

    override fun nowMillis(): Long = start.elapsedNow().inWholeMilliseconds
}
