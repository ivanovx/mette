package org.mette.protocol.wire

import org.mette.crypto.MlKem768PublicKey
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.ProtocolError
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.codec.peerAddress
import org.mette.protocol.domain.keys.PreKeyBundle

/** Байтовият формат на [PreKeyBundle] (описан там). */
public fun PreKeyBundle.encode(): ByteArray {
    val w = BinaryWriter(352)
    w.u8(version)
    w.u8(suiteId)
    w.peerAddress(address)
    w.u32(registrationId.toLong())
    w.bytes(identitySigningKey.copyBytes())
    w.bytes(identityDhKey.copyBytes())
    w.deviceCertificate(certificate)
    w.u32(signedPreKeyId.toLong())
    w.bytes(signedPreKey.copyBytes())
    w.u64(signedPreKeyTimestampMillis)
    w.bytes(signedPreKeySignature)
    val otpId = oneTimePreKeyId
    val otp = oneTimePreKey
    if (otpId != null && otp != null) {
        w.u8(1)
        w.u32(otpId.toLong())
        w.bytes(otp.copyBytes())
    } else {
        w.u8(0)
    }
    val mlKemId = oneTimeMlKemPreKeyId
    val lastResort = lastResortMlKemPreKey
    if (version == ProtocolVersion.V3) w.u8(if (mlKemId == null) 0 else 1)
    if (mlKemId != null) {
        w.u32(mlKemId.toLong())
        w.bytes(checkNotNull(oneTimeMlKemPreKey).copyBytes())
        w.bytes(checkNotNull(oneTimeMlKemPreKeySignature))
    } else if (lastResort != null) {
        w.bytes(lastResort.copyBytes())
        w.bytes(checkNotNull(lastResortMlKemPreKeySignature))
    }
    return w.toByteArray()
}

/** Строго парсване на недоверен bundle (размер, дължини, флаг 0|1, без trailing байтове). */
public fun PreKeyBundle.Companion.decode(bytes: ByteArray): PreKeyBundle {
    if (bytes.size > PreKeyBundle.MAX_ENCODED_BYTES) throw ProtocolError.MalformedPacket()
    val r = BinaryReader(bytes)
    val version = r.u8()
    if (version !in ProtocolVersion.V1..ProtocolVersion.V3) throw ProtocolError.UnsupportedVersion(version)
    val suiteId = r.u8()
    if (suiteId == 0) throw ProtocolError.MalformedPacket()
    val address = r.peerAddress()
    val registrationId = r.nonNegativeInt()
    val identitySigningKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
    val identityDhKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
    val certificate = r.deviceCertificate()
    val signedPreKeyId = r.nonNegativeInt()
    val signedPreKey = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
    val timestamp = r.u64()
    val signature = r.bytes(PreKeyBundle.SIGNATURE_SIZE)
    var otpId: Int? = null
    var otp: PublicKeyBytes? = null
    when (r.u8()) {
        0 -> Unit
        1 -> {
            otpId = r.nonNegativeInt()
            otp = PublicKeyBytes(r.bytes(PublicKeyBytes.SIZE))
        }
        else -> throw ProtocolError.MalformedPacket()
    }
    val hasOneTimeMlKem = when (version) {
        ProtocolVersion.V1 -> false
        ProtocolVersion.V2 -> true
        else -> when (r.u8()) {
            0 -> false
            1 -> true
            else -> throw ProtocolError.MalformedPacket()
        }
    }
    val mlKemId = if (hasOneTimeMlKem) r.nonNegativeInt() else null
    val mlKemKey =
        if (version == ProtocolVersion.V1) null else MlKem768PublicKey(r.bytes(MlKem768PublicKey.PUBLIC_KEY_SIZE))
    val mlKemSignature = if (version == ProtocolVersion.V1) null else r.bytes(PreKeyBundle.SIGNATURE_SIZE)
    r.requireFullyConsumed()
    return PreKeyBundle(
        version, suiteId, address, registrationId, identitySigningKey, identityDhKey, certificate,
        signedPreKeyId, signedPreKey, timestamp, signature, otpId, otp,
        mlKemId, mlKemKey.takeIf { hasOneTimeMlKem }, mlKemSignature.takeIf { hasOneTimeMlKem },
        mlKemKey.takeIf { !hasOneTimeMlKem }, mlKemSignature.takeIf { !hasOneTimeMlKem },
    )
}
