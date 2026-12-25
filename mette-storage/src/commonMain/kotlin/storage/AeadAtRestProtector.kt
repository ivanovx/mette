package org.mette.protocol.storage

import org.mette.crypto.AeadCipher
import org.mette.crypto.Bytes
import org.mette.crypto.CryptoException
import org.mette.crypto.CryptoSuite
import org.mette.crypto.DomainContext
import org.mette.crypto.DomainPurposes
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.SecretBytes
import org.mette.protocol.ProtocolError
import org.mette.protocol.domain.session.MessageKeyMaterial
import org.mette.protocol.domain.session.deriveKeyMaterial

/**
 * AEAD защита с главен ключ. За всеки blob се генерира нова сол, от която се извеждат отделен ключ и nonce.
 * Форматът остава: version u8 | salt[16] | AEAD(ciphertext).
 */
public class AeadAtRestProtector(
    private val suite: CryptoSuite,
    masterKey: SecretBytes,
) : AtRestProtector, AutoCloseable {
    private val master: SecretBytes = masterKey.copy()
    private val suiteContext = byteArrayOf(suite.suiteId.toByte())

    init {
        require(master.size == AeadCipher.KEY_SIZE) { "master key must be ${AeadCipher.KEY_SIZE} bytes" }
    }

    override fun seal(plaintext: ByteArray, context: String): ByteArray {
        val salt = suite.random.nextBytes(SALT_SIZE)
        val material = deriveMaterial(salt)
        try {
            val ciphertext = suite.aead.encrypt(material.aeadKey, material.nonce, plaintext, aad(context))
            return Bytes.concat(byteArrayOf(VERSION.toByte()), salt, ciphertext)
        } finally {
            material.close()
        }
    }

    override fun open(sealed: ByteArray, context: String): ByteArray {
        if (sealed.size < 1 + SALT_SIZE + AeadCipher.TAG_SIZE || sealed[0].toInt() != VERSION) {
            throw ProtocolError.StorageError()
        }
        val salt = sealed.copyOfRange(1, 1 + SALT_SIZE)
        val ciphertext = sealed.copyOfRange(1 + SALT_SIZE, sealed.size)
        val material = deriveMaterial(salt)
        try {
            return suite.aead.decrypt(material.aeadKey, material.nonce, ciphertext, aad(context))
        } catch (e: CryptoException.AeadAuthenticationFailed) {
            throw ProtocolError.StorageError(e)
        } finally {
            material.close()
        }
    }

    override fun close(): Unit = master.wipe()

    private fun deriveMaterial(salt: ByteArray): MessageKeyMaterial =
        suite.kdf.deriveKeyMaterial(master, DomainContext(ProtocolVersion.V1, DomainPurposes.STORAGE, suiteContext, salt))

    private fun aad(context: String): ByteArray {
        val ctx = context.encodeToByteArray()
        return Bytes.concat(MAGIC, Bytes.u32be(ctx.size), ctx)
    }

    public companion object {
        private const val VERSION = 1
        private const val SALT_SIZE = 16
        private val MAGIC: ByteArray = "mette/storage".encodeToByteArray()

        public fun generateMasterKey(suite: CryptoSuite): SecretBytes =
            SecretBytes.adopt(suite.random.nextBytes(AeadCipher.KEY_SIZE))
    }
}
