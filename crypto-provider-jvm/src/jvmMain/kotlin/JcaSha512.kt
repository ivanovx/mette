package org.mette.crypto.jvm

import org.mette.crypto.Sha512
import java.security.MessageDigest

public class JcaSha512 : Sha512 {
    override fun digest(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)
}
