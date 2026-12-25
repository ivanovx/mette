package org.mette.protocol.domain.session

import org.mette.crypto.MlKem768Encapsulation
import org.mette.crypto.MlKem768PublicKey
import org.mette.protocol.InternalMetteApi
import org.mette.protocol.ProtocolError
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.codec.BinaryWriter

/**
 * ML-KEM полетата в header-а на V3 [WirePacket]: нов ключ на подателя ([publicKey]) и/или шифротекст към последния
 * ключ на получателя. Всички съобщения от една изпращаща верига носят едни и същи полета, защото всяко от тях може да
 * пристигне първо. Входят в AAD.
 *
 * `flags u8 (1 = publicKey, 2 = ciphertext) [ | publicKey[1184] ] [ | ciphertext[1088] ]`
 */
public class PostQuantumHeader(public val publicKey: MlKem768PublicKey?, ciphertext: ByteArray?) {
    internal val ciphertextBytes: ByteArray? = ciphertext?.copyOf()

    init {
        require(ciphertextBytes == null || ciphertextBytes.size == MlKem768Encapsulation.CIPHERTEXT_SIZE) {
            "invalid ML-KEM-768 ciphertext size"
        }
    }

    public val ciphertext: ByteArray? get() = ciphertextBytes?.copyOf()

    internal val encodedSize: Int
        get() = 1 + (if (publicKey == null) 0 else MlKem768PublicKey.PUBLIC_KEY_SIZE) + (ciphertextBytes?.size ?: 0)

    @InternalMetteApi
    public fun writeTo(w: BinaryWriter) {
        w.u8((if (publicKey != null) HAS_PUBLIC_KEY else 0) or (if (ciphertextBytes != null) HAS_CIPHERTEXT else 0))
        if (publicKey != null) w.bytes(publicKey.copyBytes())
        if (ciphertextBytes != null) w.bytes(ciphertextBytes)
    }

    public companion object {
        private const val HAS_PUBLIC_KEY = 1
        private const val HAS_CIPHERTEXT = 2

        public val EMPTY: PostQuantumHeader = PostQuantumHeader(null, null)

        @InternalMetteApi
        public fun read(r: BinaryReader): PostQuantumHeader {
            val flags = r.u8()
            if (flags == 0) return EMPTY
            if (flags and (HAS_PUBLIC_KEY or HAS_CIPHERTEXT).inv() != 0) throw ProtocolError.MalformedPacket()
            return PostQuantumHeader(
                if (flags and HAS_PUBLIC_KEY != 0) MlKem768PublicKey(r.bytes(MlKem768PublicKey.PUBLIC_KEY_SIZE)) else null,
                if (flags and HAS_CIPHERTEXT != 0) r.bytes(MlKem768Encapsulation.CIPHERTEXT_SIZE) else null,
            )
        }
    }
}
