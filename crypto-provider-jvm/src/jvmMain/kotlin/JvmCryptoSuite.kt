package org.mette.crypto.jvm

import org.mette.crypto.CryptoSuite
import org.mette.crypto.HkdfSha256

public object JvmCryptoSuite {
    public fun create(aead: AeadKind): CryptoSuite {
        val random = JcaSecureRandomSource()
        return CryptoSuite(
            suiteId = aead.suiteId,
            keyAgreement = JcaX25519KeyAgreement(random),
            signer = JcaEd25519Signer(random),
            verifier = JcaEd25519Verifier(),
            kdf = HkdfSha256(JcaHmacSha256()),
            sha512 = JcaSha512(),
            aead = JcaAeadCipher(aead),
            random = random,
            mlKem768 = JcaMlKem768(random),
        )
    }
}
