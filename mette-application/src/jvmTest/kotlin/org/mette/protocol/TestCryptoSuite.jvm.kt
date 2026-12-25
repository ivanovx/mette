package org.mette.protocol

import org.mette.crypto.CryptoSuite
import org.mette.crypto.jvm.AeadKind
import org.mette.crypto.jvm.JvmCryptoSuite

actual suspend fun testCryptoSuite(): CryptoSuite = JvmCryptoSuite.create(AeadKind.CHACHA20_POLY1305)
