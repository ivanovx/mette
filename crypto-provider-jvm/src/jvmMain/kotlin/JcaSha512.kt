package org.mette.crypto.jvm

import java.security.MessageDigest
import org.mette.crypto.Sha512

public class JcaSha512 : Sha512 {
    override fun digest(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)

    override fun iterate(initial: ByteArray, suffix: ByteArray, rounds: Int): ByteArray {
        require(rounds >= 1) { "rounds must be positive" }
        val sha = MessageDigest.getInstance("SHA-512")
        var input = initial
        val hash = ByteArray(sha.digestLength)
        repeat(rounds) {
            sha.update(input)
            sha.update(suffix)
            sha.digest(hash, 0, hash.size)
            input = hash
        }
        return hash
    }
}
