package org.mette.crypto.jvm

import org.bouncycastle.math.ec.rfc8032.Ed25519
import org.mette.crypto.Bytes
import org.mette.crypto.DomainContext
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SignatureVerifier
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

public class JcaEd25519Verifier : SignatureVerifier {
    override fun verify(
        publicKey: PublicKeyBytes,
        message: ByteArray,
        signature: ByteArray,
        domain: DomainContext,
    ): Boolean {
        if (signature.size != SIGNATURE_SIZE) return false
        val encodedKey = publicKey.copyBytes()
        if (isSmallOrder(encodedKey) || isSmallOrder(signature)) return false // ключът и R, както в libsodium
        val payload = domain.signingPayload(message)
        // Bouncy Castle проверява уравнението, умножено по 8, т.е. приема повече от JCA и libsodium. Разлика има само при
        // ключ или R извън основната подгрупа (честен подписващ не създава такива); там решава JCA, за да приемат всички
        // платформи едно и също.
        if (!Ed25519.verify(signature, 0, encodedKey, 0, payload, 0, payload.size)) return false
        if (Ed25519.validatePublicKeyFull(encodedKey, 0) && Ed25519.validatePublicKeyFull(signature, 0)) return true
        return verifyWithJca(encodedKey, payload, signature)
    }

    private fun verifyWithJca(encodedKey: ByteArray, payload: ByteArray, signature: ByteArray): Boolean =
        try {
            val key = KeyFactory.getInstance("Ed25519")
                .generatePublic(X509EncodedKeySpec(Bytes.concat(ED25519_SPKI_PREFIX, encodedKey)))
            val sig = Signature.getInstance("Ed25519")
            sig.initVerify(key)
            sig.update(payload)
            sig.verify(signature)
        } catch (e: GeneralSecurityException) {
            false
        }

    public companion object {
        public const val SIGNATURE_SIZE: Int = 64

        /**
         * Кодировките на точките от малък ред (без знаковия бит), както в libsodium. JCA не ги отхвърля, а под такъв
         * "ключ" един и същи подпис е валиден за всяко съобщение.
         */
        private val SMALL_ORDER_KEYS: List<ByteArray> = listOf(
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ).map { it.hexToByteArray() }

        /** Гледа първите 32 байта: ключ или R в началото на подпис. */
        private fun isSmallOrder(encoded: ByteArray): Boolean {
            val y = encoded.copyOf(32).also { it[31] = (it[31].toInt() and 0x7F).toByte() }
            return SMALL_ORDER_KEYS.any { it.contentEquals(y) }
        }
    }
}
