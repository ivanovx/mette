@file:OptIn(ExperimentalWasmJsInterop::class)

package org.mette.crypto.wasm

import kotlin.js.ExperimentalWasmJsInterop

import org.mette.crypto.CryptoException
import org.mette.crypto.MlKem768
import org.mette.crypto.MlKem768Encapsulation
import org.mette.crypto.MlKem768KeyPair
import org.mette.crypto.MlKem768PublicKey
import org.mette.crypto.SecretBytes
import org.mette.crypto.SecureRandomSource

internal class NobleMlKem768(private val random: SecureRandomSource) : MlKem768 {
    override fun generateKeyPair(): MlKem768KeyPair {
        val seedBytes = random.nextBytes(SEED_SIZE)
        val seed = seedBytes.toUint8Array()
        val generated = try {
            ml_kem768.keygen(seed)
        } finally {
            seedBytes.fill(0)
            seed.wipe()
        }
        return try {
            MlKem768KeyPair(
                MlKem768PublicKey(generated.publicKey.toByteArrayCopy()),
                SecretBytes.adopt(generated.secretKey.toByteArrayCopy()),
            )
        } finally {
            generated.secretKey.wipe()
        }
    }

    override fun encapsulate(publicKey: MlKem768PublicKey): MlKem768Encapsulation {
        val publicBytes = publicKey.copyBytes().toUint8Array()
        val messageBytes = random.nextBytes(COINS_SIZE)
        val message = messageBytes.toUint8Array()
        val encapsulated = try {
            ml_kem768.encapsulate(publicBytes, message)
        } catch (e: Throwable) {
            throw CryptoException.InvalidPublicKey(cause = e) // FIPS 203 §7.2 modulus check
        } finally {
            messageBytes.fill(0)
            message.wipe()
        }
        return try {
            MlKem768Encapsulation(
                encapsulated.cipherText.toByteArrayCopy(),
                SecretBytes.adopt(encapsulated.sharedSecret.toByteArrayCopy()),
            )
        } finally {
            encapsulated.sharedSecret.wipe()
        }
    }

    override fun decapsulate(ciphertext: ByteArray, privateKey: SecretBytes): SecretBytes {
        if (ciphertext.size != MlKem768Encapsulation.CIPHERTEXT_SIZE) {
            throw CryptoException.InvalidCiphertext()
        }
        if (privateKey.size != MlKem768KeyPair.PRIVATE_KEY_SIZE) {
            throw CryptoException.InvalidPrivateKey()
        }

        val encodedPrivateKeyBytes = privateKey.copyBytes()
        val encodedPrivateKey = encodedPrivateKeyBytes.toUint8Array()
        val encapsulation = ciphertext.toUint8Array()
        val sharedSecret = try {
            ml_kem768.decapsulate(encapsulation, encodedPrivateKey)
        } catch (e: Throwable) {
            throw CryptoException.InvalidPrivateKey(cause = e) // FIPS 203 §7.3 hash check
        } finally {
            encodedPrivateKeyBytes.fill(0)
            encodedPrivateKey.wipe()
        }
        return try {
            SecretBytes.adopt(sharedSecret.toByteArrayCopy())
        } finally {
            sharedSecret.wipe()
        }
    }

    private companion object {
        const val SEED_SIZE = 64
        const val COINS_SIZE = 32
    }
}
