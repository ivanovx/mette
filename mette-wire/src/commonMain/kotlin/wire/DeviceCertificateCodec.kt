package org.mette.protocol.wire

import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.account.DeviceCertificate

/** `accountKey[32] | signature[64]` */
internal fun BinaryWriter.deviceCertificate(certificate: DeviceCertificate) {
    bytes(certificate.accountKey.key.copyBytes())
    bytes(certificate.signature)
}

internal fun BinaryReader.deviceCertificate(): DeviceCertificate {
    val accountKey = AccountPublicKey(PublicKeyBytes(bytes(PublicKeyBytes.SIZE)))
    return DeviceCertificate(accountKey, bytes(DeviceCertificate.SIGNATURE_SIZE))
}
