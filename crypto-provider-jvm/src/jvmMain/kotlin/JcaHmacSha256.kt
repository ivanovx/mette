package org.mette.crypto.jvm

import java.security.GeneralSecurityException
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.mette.crypto.CryptoException
import org.mette.crypto.HmacSha256

public class JcaHmacSha256 : HmacSha256 {
    override fun mac(key: ByteArray, data: ByteArray): ByteArray = keyed(key).doFinal(data)

    /** `doFinal` връща [Mac] в начално състояние със същия ключ, затова ключът се разгръща само веднъж. */
    override fun <R> withKey(key: ByteArray, block: (mac: (ByteArray) -> ByteArray) -> R): R {
        val mac = keyed(key)
        return block(mac::doFinal)
    }

    private fun keyed(key: ByteArray): Mac =
        try {
            Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }
        } catch (e: GeneralSecurityException) {
            throw CryptoException.ProviderFailure(cause = e)
        }
}
