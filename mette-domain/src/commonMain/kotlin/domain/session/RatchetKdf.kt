package org.mette.protocol.domain.session

import org.mette.crypto.DomainContext
import org.mette.crypto.DomainPurposes
import org.mette.crypto.KeyDerivationFunction
import org.mette.crypto.MlKem768PublicKey
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.SecretBytes

/** Всички KDF стъпки на Double Ratchet, с отделен domain label за всяка. */
public class RatchetKdf(
    private val kdf: KeyDerivationFunction,
    internal val protocolVersion: Int = ProtocolVersion.V1,
) {
    // Без сол и контекст: едни и същи за всяко съобщение, затова се кодират веднъж.
    private val chainDomain = DomainContext(protocolVersion, DomainPurposes.RATCHET_CHAIN)
    private val messageKeyDomain = DomainContext(protocolVersion, DomainPurposes.MESSAGE_KEY)

    public class RootStep(public val rootKey: SecretBytes, public val chainKey: SecretBytes) : AutoCloseable {
        override fun close() {
            rootKey.wipe()
            chainKey.wipe()
        }
    }

    public class ChainStep(public val nextChainKey: SecretBytes, public val messageSeed: SecretBytes) : AutoCloseable {
        override fun close() {
            nextChainKey.wipe()
            messageSeed.wipe()
        }
    }

    /** (RK, DH изход) -> (RK', CK). */
    public fun rootStep(rootKey: SecretBytes, dhOutput: SecretBytes): RootStep {
        val domain = rootKey.withBytes { DomainContext(protocolVersion, DomainPurposes.RATCHET_ROOT, salt = it) }
        try {
            val (a, b) = splitInHalf(kdf.derive(dhOutput, domain, 2 * KEY_LEN))
            return RootStep(a, b)
        } finally {
            domain.wipe()
        }
    }

    /**
     * (RK, DH изход, ML-KEM секрет) -> (RK', CK). Стъпката е сигурна, докато поне един от двата секрета е неизвестен;
     * ключът и шифротекстът влизат в контекста, за да е вързана точно към тази капсулация.
     */
    public fun hybridRootStep(
        rootKey: SecretBytes,
        dhOutput: SecretBytes,
        kemSecret: SecretBytes,
        kemPublicKey: MlKem768PublicKey,
        kemCiphertext: ByteArray,
    ): RootStep {
        val transcript = kemPublicKey.copyBytes() + kemCiphertext
        val domain = rootKey.withBytes {
            DomainContext(protocolVersion, DomainPurposes.RATCHET_ROOT_HYBRID, transcript, it)
        }
        val ikm = dhOutput.withBytes { dh -> kemSecret.withBytes { kem -> SecretBytes.adopt(dh + kem) } }
        try {
            val (a, b) = splitInHalf(kdf.derive(ikm, domain, 2 * KEY_LEN))
            return RootStep(a, b)
        } finally {
            ikm.wipe()
            domain.wipe()
        }
    }

    /** CK -> (CK', message seed). */
    public fun chainStep(chainKey: SecretBytes): ChainStep {
        val (next, seed) = splitInHalf(kdf.derive(chainKey, chainDomain, 2 * KEY_LEN))
        return ChainStep(next, seed)
    }

    /** (message seed, сол на пакета) -> (AEAD ключ, nonce). Без сол — само във V1. */
    public fun expandMessageKey(seed: SecretBytes, salt: ByteArray? = null): MessageKeyMaterial =
        kdf.deriveKeyMaterial(
            seed,
            if (salt == null) messageKeyDomain else DomainContext(protocolVersion, DomainPurposes.MESSAGE_KEY, salt),
        )

    private fun splitInHalf(out: SecretBytes): Pair<SecretBytes, SecretBytes> =
        try {
            out.withBytes {
                Pair(
                    SecretBytes.adopt(it.copyOfRange(0, KEY_LEN)),
                    SecretBytes.adopt(it.copyOfRange(KEY_LEN, 2 * KEY_LEN)),
                )
            }
        } finally {
            out.wipe()
        }

    private companion object {
        const val KEY_LEN = 32
    }
}
