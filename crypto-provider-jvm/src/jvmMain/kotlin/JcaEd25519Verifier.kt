package org.mette.crypto.jvm

import org.mette.crypto.Bytes
import org.mette.crypto.CryptoException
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
        if (isSmallOrder(encodedKey)) return false
        val key = try {
            KeyFactory.getInstance("Ed25519")
                .generatePublic(X509EncodedKeySpec(Bytes.concat(ED25519_SPKI_PREFIX, encodedKey)))
        } catch (e: GeneralSecurityException) {
            throw CryptoException.InvalidPublicKey(cause = e)
        }
        return try {
            val sig = Signature.getInstance("Ed25519")
            sig.initVerify(key)
            sig.update(domain.signingPayload(message))
            sig.verify(signature)
        } catch (e: GeneralSecurityException) {
            false
        }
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

        private fun isSmallOrder(key: ByteArray): Boolean {
            val y = key.copyOf().also { it[31] = (it[31].toInt() and 0x7F).toByte() }
            return SMALL_ORDER_KEYS.any { it.contentEquals(y) }
        }
    }
}
