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
        val key = try {
            KeyFactory.getInstance("Ed25519")
                .generatePublic(X509EncodedKeySpec(Bytes.concat(ED25519_SPKI_PREFIX, publicKey.copyBytes())))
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
    }
}
