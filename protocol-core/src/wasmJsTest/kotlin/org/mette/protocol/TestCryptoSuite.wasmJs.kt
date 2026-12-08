package org.mette.protocol

import org.mette.crypto.CryptoSuite
import org.mette.crypto.wasm.SodiumCryptoSuite

actual suspend fun testCryptoSuite(): CryptoSuite = SodiumCryptoSuite.create()
