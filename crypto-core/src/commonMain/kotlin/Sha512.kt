package org.mette.crypto

/** SHA-512 (fingerprints, safety numbers — съвместимо със Signal). Не се ползва като KDF или MAC. */
public interface Sha512 {
    public fun digest(data: ByteArray): ByteArray

    /** `h = SHA-512(h || suffix)`, повторено [rounds] пъти от [initial]; един работен буфер за всички итерации. */
    public fun iterate(initial: ByteArray, suffix: ByteArray, rounds: Int): ByteArray {
        require(rounds >= 1) { "rounds must be positive" }
        var hash = digest(Bytes.concat(initial, suffix))
        val buffer = ByteArray(hash.size + suffix.size)
        suffix.copyInto(buffer, hash.size)
        repeat(rounds - 1) {
            hash.copyInto(buffer)
            hash = digest(buffer)
        }
        return hash
    }
}
