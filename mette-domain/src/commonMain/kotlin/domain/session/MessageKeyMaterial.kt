package org.mette.protocol.domain.session

import org.mette.crypto.AeadCipher
import org.mette.crypto.DomainContext
import org.mette.crypto.KeyDerivationFunction
import org.mette.crypto.SecretBytes
import org.mette.protocol.InternalMetteApi

/** Ключ + nonce за ЕДНО съобщение. Nonce е детерминиран от еднократния message key, затова е уникален. */
public class MessageKeyMaterial(public val aeadKey: SecretBytes, public val nonce: ByteArray) : AutoCloseable {
    override fun close() {
        aeadKey.wipe()
        nonce.fill(0)
    }
}

/** Извежда AEAD ключ и nonce с едно извикване на KDF; междинният изход се занулява. */
@InternalMetteApi
public fun KeyDerivationFunction.deriveKeyMaterial(ikm: SecretBytes, domain: DomainContext): MessageKeyMaterial {
    val out = derive(ikm, domain, AeadCipher.KEY_SIZE + AeadCipher.NONCE_SIZE)
    try {
        return out.withBytes {
            MessageKeyMaterial(
                SecretBytes.adopt(it.copyOfRange(0, AeadCipher.KEY_SIZE)),
                it.copyOfRange(AeadCipher.KEY_SIZE, AeadCipher.KEY_SIZE + AeadCipher.NONCE_SIZE),
            )
        }
    } finally {
        out.wipe()
    }
}
