package org.mette.crypto.jvm

import org.bouncycastle.math.ec.rfc8032.Ed25519
import org.mette.crypto.DomainContext
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SecretBytes
import org.mette.crypto.SecureRandomSource
import org.mette.crypto.Signer

/** Ed25519 (RFC 8032) през Bouncy Castle: същите детерминирани подписи като JCA, около десет пъти по-бързо. */
public class JcaEd25519Signer(
    private val random: SecureRandomSource = JcaSecureRandomSource(),
) : Signer {
    override fun generateKeyPair(): KeyPairBytes {
        val seed = random.nextBytes(Ed25519.SECRET_KEY_SIZE)
        val publicKey = ByteArray(Ed25519.PUBLIC_KEY_SIZE)
        Ed25519.generatePublicKey(seed, 0, publicKey, 0)
        return KeyPairBytes(SecretBytes.adopt(seed), PublicKeyBytes(publicKey))
    }

    override fun sign(privateKey: SecretBytes, message: ByteArray, domain: DomainContext): ByteArray {
        val payload = domain.signingPayload(message)
        val signature = ByteArray(Ed25519.SIGNATURE_SIZE)
        privateKey.withBytes { Ed25519.sign(it, 0, payload, 0, payload.size, signature, 0) }
        return signature
    }
}
