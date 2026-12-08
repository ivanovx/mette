package org.mette.protocol

import org.mette.crypto.SecretBytes

/** Ключ + nonce за ЕДНО съобщение. Nonce е детерминиран от еднократния message key, затова е уникален. */
public class MessageKeyMaterial(public val aeadKey: SecretBytes, public val nonce: ByteArray) : AutoCloseable {
    override fun close() {
        aeadKey.wipe()
        nonce.fill(0)
    }
}
