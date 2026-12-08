package org.mette.crypto

/** FIPS 203 ML-KEM-768. Implementations must use the injected cryptographic random source for all coins. */
public interface MlKem768 {
    public fun generateKeyPair(): MlKem768KeyPair

    public fun encapsulate(publicKey: MlKem768PublicKey): MlKem768Encapsulation

    /** ML-KEM uses implicit rejection: a same-length invalid ciphertext returns a pseudorandom secret. */
    public fun decapsulate(ciphertext: ByteArray, privateKey: SecretBytes): SecretBytes
}
