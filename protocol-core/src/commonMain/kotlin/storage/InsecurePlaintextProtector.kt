package org.mette.protocol.storage

/** НЕ ШИФРОВА. Само за тестове и разработка — ключовете остават в чист вид в сториджа. */
public object InsecurePlaintextProtector : AtRestProtector {
    override fun seal(plaintext: ByteArray, context: String): ByteArray = plaintext.copyOf()

    override fun open(sealed: ByteArray, context: String): ByteArray = sealed.copyOf()
}
