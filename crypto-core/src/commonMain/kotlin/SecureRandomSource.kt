package org.mette.crypto

public interface SecureRandomSource {
    public fun nextBytes(length: Int): ByteArray

    public fun fillBytes(target: ByteArray, offset: Int, length: Int)
}
