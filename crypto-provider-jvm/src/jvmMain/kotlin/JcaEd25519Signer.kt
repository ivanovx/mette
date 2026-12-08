package org.mette.crypto.jvm

import org.mette.crypto.Bytes
import org.mette.crypto.CryptoException
import org.mette.crypto.DomainContext
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.SecretBytes
import org.mette.crypto.Signer
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec

public class JcaEd25519Signer : Signer {
    override fun generateKeyPair(): KeyPairBytes = rawKeyPair("Ed25519")

    override fun sign(privateKey: SecretBytes, message: ByteArray, domain: DomainContext): ByteArray {
        val pkcs8 = privateKey.withBytes { Bytes.concat(ED25519_PKCS8_PREFIX, it) }
        val payload = domain.signingPayload(message)
        try {
            val key = KeyFactory.getInstance("Ed25519").generatePrivate(PKCS8EncodedKeySpec(pkcs8))
            val sig = Signature.getInstance("Ed25519")
            sig.initSign(key)
            sig.update(payload)
            return sig.sign()
        } catch (e: GeneralSecurityException) {
            throw CryptoException.ProviderFailure(cause = e)
        } finally {
            pkcs8.fill(0)
        }
    }
}
