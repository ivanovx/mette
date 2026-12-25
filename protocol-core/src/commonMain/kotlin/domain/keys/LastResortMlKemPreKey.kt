package org.mette.protocol.domain.keys

import org.mette.crypto.MlKem768KeyPair
import org.mette.protocol.wire.PreKeyBundle

/**
 * Резервният ML-KEM ключ на един signed prekey: ползва се, когато еднократните ML-KEM ключове са свършили, и живее
 * точно колкото signed prekey-а. Подписан е в отделен домейн и с id-то на signed prekey-а.
 */
public class LastResortMlKemPreKey(public val keyPair: MlKem768KeyPair, signature: ByteArray) : AutoCloseable {
    private val signatureBytes: ByteArray = signature.copyOf()

    init {
        require(signatureBytes.size == PreKeyBundle.SIGNATURE_SIZE) {
            "signature must be ${PreKeyBundle.SIGNATURE_SIZE} bytes"
        }
    }

    public val signature: ByteArray get() = signatureBytes.copyOf()

    public fun copy(): LastResortMlKemPreKey =
        LastResortMlKemPreKey(MlKem768KeyPair(keyPair.publicKey, keyPair.privateKey.copy()), signatureBytes)

    override fun close(): Unit = keyPair.close()
}
