package org.mette.backend

import org.mette.crypto.CryptoException
import org.mette.crypto.PublicKeyBytes
import org.mette.protocol.ProtocolError
import org.mette.protocol.domain.keys.OneTimeMlKemPreKeyUpload
import org.mette.protocol.domain.keys.PreKeyBundle
import org.mette.protocol.domain.trust.PreKeyBundleVerifier
import org.mette.protocol.wire.decode
import org.mette.protocol.wire.encode

/** Сглобява bundle за изтегляне, като добавя неподлежащо на подписване one-time prekey. */
public object BundleAssembler {
    @JvmStatic
    @Throws(ProtocolError::class)
    public fun withOneTimePreKey(
        bundleBytes: ByteArray, 
        oneTimePreKeyId: Int, 
        oneTimePreKey: ByteArray): ByteArray {
            
        require(oneTimePreKeyId >= 0) { 
            "oneTimePreKeyId must be non-negative" 
            }
        
        val bundle = PreKeyBundle.decode(bundleBytes)
        
        require(bundle.oneTimePreKey == null) { 
            "bundle already carries a one-time prekey" 
        }            
        
        if (oneTimePreKey.size != PublicKeyBytes.SIZE) throw ProtocolError.MalformedPacket()
        
        val key = PublicKeyBytes(oneTimePreKey)
        
        PreKeyBundleVerifier(Suites.forId(bundle.suiteId)).verifyDhPublicKey(key)
        
        return bundle.withOneTimePreKey(oneTimePreKeyId, key).encode()
    }

    /** V1 bundle става V2; във V3 еднократният ключ заменя резервния. */
    @JvmStatic
    @Throws(ProtocolError::class)
    public fun withOneTimeMlKemPreKey(
        bundleBytes: ByteArray, 
        preKey: OneTimeMlKemPreKeyUpload): ByteArray {
        
        val bundle = PreKeyBundle.decode(bundleBytes)
        
        require(bundle.oneTimeMlKemPreKey == null) {
            "bundle already carries a one-time ML-KEM prekey"
        }
        
        val suite = Suites.forId(bundle.suiteId)
        
        if (suite.mlKem768 == null) throw ProtocolError.PostQuantumUnavailable()
        
        val valid = try {
            suite.verifier.verify(
                bundle.identitySigningKey,
                PreKeyBundle.oneTimeMlKemSignedPayload(
                    bundle.address, bundle.registrationId, bundle.identitySigningKey, bundle.identityDhKey,
                    bundle.certificate.accountKey, preKey.id, preKey.publicKey,
                ),
                preKey.signature,
                PreKeyBundle.oneTimeMlKemSigningDomain(bundle.suiteId),
            )
        } catch (e: CryptoException.InvalidPublicKey) {
            throw ProtocolError.InvalidPublicKey(e)
        }
        
        if (!valid) throw ProtocolError.InvalidSignature()
        
        return bundle.withOneTimeMlKemPreKey(preKey).encode()
    }
}
