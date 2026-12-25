package org.mette.protocol.domain.session

import org.mette.crypto.MlKem768Encapsulation
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.InternalMetteApi

/** X3DH данни на инициатора, докато не е получен първи отговор — до тогава всяко съобщение е `PreKeyMessage`. */
public class PendingPreKey(
    public val ephemeralKey: PublicKeyBytes,
    public val signedPreKeyId: Int,
    public val oneTimePreKeyId: Int?,
    signature: ByteArray,
    public val registrationId: Int,
    public val oneTimeMlKemPreKeyId: Int? = null,
    /** ML-KEM шифротекстът на handshake-а; във V3 може да е и към резервния ключ (тогава id-то е `null`). */
    oneTimeMlKemCiphertext: ByteArray? = null,
    public val handshakeVersion: Int = if (oneTimeMlKemPreKeyId == null) ProtocolVersion.V1 else ProtocolVersion.V2,
) {
    private val signatureBytes: ByteArray = signature.copyOf()
    private val mlKemCiphertextBytes: ByteArray? = oneTimeMlKemCiphertext?.copyOf()

    public val signature: ByteArray get() = signatureBytes.copyOf()
    public val oneTimeMlKemCiphertext: ByteArray? get() = mlKemCiphertextBytes?.copyOf()

    init {
        requireHandshakeShape(handshakeVersion, oneTimeMlKemPreKeyId, mlKemCiphertextBytes)
        require(oneTimeMlKemPreKeyId == null || oneTimeMlKemPreKeyId >= 0) {
            "oneTimeMlKemPreKeyId must be non-negative"
        }
        require(
            mlKemCiphertextBytes == null ||
                mlKemCiphertextBytes.size == MlKem768Encapsulation.CIPHERTEXT_SIZE,
        ) { "invalid ML-KEM-768 ciphertext size" }
    }
}

/** V1 няма ML-KEM; V2 изисква еднократен ключ; V3 — шифротекст към еднократен (с id) или към резервния ключ. */
@InternalMetteApi
public fun requireHandshakeShape(version: Int, oneTimeMlKemPreKeyId: Int?, mlKemCiphertext: ByteArray?) {
    require(version in ProtocolVersion.V1..ProtocolVersion.V3) { "unsupported prekey message version" }
    require((version == ProtocolVersion.V1) == (mlKemCiphertext == null)) { "ML-KEM ciphertext does not match the version" }
    when (version) {
        ProtocolVersion.V1 -> require(oneTimeMlKemPreKeyId == null) { "version 1 has no ML-KEM prekey" }
        ProtocolVersion.V2 -> require(oneTimeMlKemPreKeyId != null) { "version 2 requires a one-time ML-KEM prekey" }
    }
}
