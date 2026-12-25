package org.mette.protocol.storage.memory

import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.mette.protocol.ProtocolError
import org.mette.protocol.application.port.SessionLockManager

public class MutexSessionLockManager : SessionLockManager {
    private class Entry {
        val mutex = Mutex()
        var users = 0
    }

    private val guard = Mutex()
    private val locks = HashMap<String, Entry>()

    override suspend fun <T> withSessionLock(lockKey: String, timeoutMillis: Long, block: suspend () -> T): T {
        val entry = guard.withLock { locks.getOrPut(lockKey) { Entry() }.also { it.users++ } }
        try {
            withTimeoutOrNull(timeoutMillis) {
                entry.mutex.lock()
                true
            } ?: throw ProtocolError.OperationTimeout()
            try {
                return block()
            } finally {
                entry.mutex.unlock()
            }
        } finally {
            withContext(NonCancellable) {
                guard.withLock {
                    entry.users--
                    if (entry.users == 0) locks.remove(lockKey)
                }
            }
        }
    }
}
