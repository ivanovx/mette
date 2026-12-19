package org.mette.crypto

/** HKDF-SHA256 (RFC 5869) върху произволна [HmacSha256] имплементация — чист Kotlin, без платформена зависимост. */
public class HkdfSha256(private val hmac: HmacSha256) : KeyDerivationFunction {
    override fun derive(
        ikm: SecretBytes, 
        domain: DomainContext, 
        outputLength: Int): SecretBytes {
            
        require(outputLength in 1..MAX_OUTPUT) { 
            "outputLength must be 1..$MAX_OUTPUT" 
            }
        
        val info = domain.encodedInfo
        
        return ikm.withBytes { 
            ikmBytes -> val prk = extract(domain.saltOrNull(), ikmBytes)
            
            try {
                SecretBytes.adopt(expand(prk, info, outputLength))
            } finally {
                prk.fill(0)
            }
        }
    }

    public fun extract(salt: ByteArray?, ikm: ByteArray): ByteArray {
        val key = if (salt == null || salt.isEmpty()) {
            ByteArray(HASH_LEN) 
        } else {
            salt
        }
        
        return hmac.mac(key, ikm)
    }

    public fun expand(prk: ByteArray, info: ByteArray, length: Int): ByteArray {
        require(prk.size >= HASH_LEN) { 
            "PRK too short" 
        }
            
        require(length in 1..MAX_OUTPUT) {
            "length must be 1..$MAX_OUTPUT" 
        }
        
        val okm = ByteArray(length)
        // T(i) = HMAC(prk, T(i-1) || info || i); T(0) е празен, затова първият вход е без първите HASH_LEN байта.
        val input = ByteArray(HASH_LEN + info.size + 1)
        info.copyInto(input, HASH_LEN)

        hmac.withKey(prk) { mac ->
            var position = 0
            var counter = 1

            while (position < length) {
                input[input.size - 1] = counter.toByte()
                val block = mac(if (counter == 1) input.copyOfRange(HASH_LEN, input.size) else input)
                val take = minOf(HASH_LEN, length - position)

                block.copyInto(okm, position, 0, take)
                position += take
                counter++
                if (position < length) block.copyInto(input)
                block.fill(0)
            }
        }

        input.fill(0)

        return okm
    }

    public companion object {
        public const val HASH_LEN: Int = 32
        public const val MAX_OUTPUT: Int = 255 * HASH_LEN
    }
}
