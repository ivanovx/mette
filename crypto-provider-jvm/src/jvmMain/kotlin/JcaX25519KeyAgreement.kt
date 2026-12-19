package org.mette.crypto.jvm

import org.bouncycastle.math.ec.rfc7748.X25519
import org.mette.crypto.CryptoException
import org.mette.crypto.KeyAgreement
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SecretBytes
import org.mette.crypto.SecureRandomSource

/**
 * X25519 през Bouncy Castle: няколко пъти по-бърз от JCA (двата DH и новият ключ са почти цялата цена на ratchet стъпката)
 * и работи направо върху нашите буфери, така че не остават копия на ключа в JCA обекти.
 */
public class JcaX25519KeyAgreement(
    private val random: SecureRandomSource = JcaSecureRandomSource(),
) : KeyAgreement {
    override fun generateKeyPair(): KeyPairBytes {
        val privateKey = random.nextBytes(X25519.SCALAR_SIZE)
        val publicKey = ByteArray(X25519.POINT_SIZE)
        X25519.scalarMultBase(privateKey, 0, publicKey, 0)
        return KeyPairBytes(SecretBytes.adopt(privateKey), PublicKeyBytes(publicKey))
    }

    override fun agree(privateKey: SecretBytes, peerPublicKey: PublicKeyBytes): SecretBytes {
        val secret = ByteArray(X25519.POINT_SIZE)
        val peer = peerPublicKey.copyBytes()
        // false => нулев резултат, т.е. точка от малък ред
        if (!privateKey.withBytes { X25519.calculateAgreement(it, 0, peer, 0, secret, 0) }) {
            throw CryptoException.InvalidPublicKey("Low-order point rejected")
        }
        return SecretBytes.adopt(secret)
    }
}
