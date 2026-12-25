package org.mette.protocol.storage

import kotlin.text.CharacterCodingException
import org.mette.crypto.KeyPairBytes
import org.mette.crypto.MlKem768Encapsulation
import org.mette.crypto.MlKem768KeyPair
import org.mette.crypto.MlKem768PublicKey
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SecretBytes
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolError
import org.mette.protocol.codec.BinaryReader
import org.mette.protocol.codec.BinaryWriter
import org.mette.protocol.codec.peerAddress
import org.mette.protocol.domain.account.AccountKeyPair
import org.mette.protocol.domain.account.AccountPublicKey
import org.mette.protocol.domain.account.DeviceCertificate
import org.mette.protocol.domain.account.DeviceIdentity
import org.mette.protocol.domain.account.DeviceInfo
import org.mette.protocol.domain.account.IdentityKeyPair
import org.mette.protocol.domain.keys.LastResortMlKemPreKey
import org.mette.protocol.domain.keys.OneTimeMlKemPreKeyRecord
import org.mette.protocol.domain.keys.OneTimePreKeyRecord
import org.mette.protocol.domain.keys.SignedPreKeyRecord
import org.mette.protocol.domain.session.PendingPreKey
import org.mette.protocol.domain.session.PostQuantumHeader
import org.mette.protocol.domain.session.PostQuantumRatchet
import org.mette.protocol.domain.session.RatchetChain
import org.mette.protocol.domain.session.SessionRecord
import org.mette.protocol.domain.session.SessionState
import org.mette.protocol.wire.writeTo

/** Повредени или неразбираеми данни в сториджа: всяка грешка при декодиране е [ProtocolError.StorageError]. */
internal inline fun <T> decoding(block: () -> T): T =
    try {
        block()
    } catch (e: ProtocolError.StorageError) {
        throw e
    } catch (e: ProtocolError) {
        throw ProtocolError.StorageError(e)
    } catch (e: IllegalArgumentException) {
        throw ProtocolError.StorageError(e)
    }

/**
 * Версиониран двоичен формат на постоянното състояние (big-endian, същите примитиви като wire форматите).
 * Първият байт на всеки blob е версията. Session record се пише като v3 (v1 и v2 се четат); SignedPreKey е v2,
 * когато има резервен ML-KEM ключ; останалите записи са v1.
 * Непозната версия или остатъчни байтове => StorageError.
 * Буферите с тайни се зануляват след употреба.
 *
 * ```
 * SessionRecord  = ver u8 | state(current) | count u16 | state(previous) * count
 * state          = lp(sessionId) | address | remoteRegistrationId u32 | localIdentityDh[32] | remoteIdentityDh[32]
 *                  | opt(baseKey) | rootKey[32] | dhSelfPrivate[32] | dhSelfPublic[32] | opt(dhRemote)
 *                  | opt(chain) send | opt(chain) recv | previousSendChainLength u64 | opt(pending)
 *                  | opt(pqRatchet) (session v3)
 * chain          = chainKey[32] | counter u64
 * pending        = ephemeral[32] | signedPreKeyId u32 | opt(oneTimePreKeyId u32) | signature[64] | registrationId u32
 *                  | opt(oneTimeMlKemPreKeyId u32 | mlKemCiphertext[1088])                        (session v2)
 *                  | handshakeVersion u8 | opt(oneTimeMlKemPreKeyId u32) | opt(mlKemCiphertext[1088]) (session v3)
 * pqRatchet      = PostQuantumHeader | opt(selfPrivate[2400] | selfPublic[1184]) | opt(remotePublic[1184])
 *                  | chainsSinceKey u32
 * SignedPreKey   = ver | id u32 | private[32] | public[32] | timestamp u64 | signature[64]
 *                  [ | mlKemPrivate[2400] | mlKemPublic[1184] | mlKemSignature[64] ] (v2)
 * OneTimePreKey  = ver | id u32 | private[32] | public[32]
 * IdentityPair   = ver | signingPriv[32] | signingPub[32] | dhPriv[32] | dhPub[32]
 * LocalIdentity  = ver (2) | address | registrationId u32 | IdentityPair-body (ключовете на устройството)
 *                  | accountKey[32] | certificateSignature[64] | opt(accountSigningPriv[32])
 * RemoteIdentity = ver (2) | accountKey[32]
 * Devices        = ver | count u16 | (deviceId u32 | registrationId u32) * count
 * opt(x)         = 0 | 1 x
 * ```
 */
internal object StateCodec {
    private const val VERSION = 1
    private const val SESSION_VERSION = 3
    private const val SIGNED_PREKEY_VERSION_ML_KEM = 2
    private const val IDENTITY_VERSION = 2
    private const val KEY = PublicKeyBytes.SIZE
    private const val SIGNATURE = 64
    private const val ML_KEM_PRIVATE = MlKem768KeyPair.PRIVATE_KEY_SIZE
    private const val ML_KEM_PUBLIC = MlKem768PublicKey.PUBLIC_KEY_SIZE
    private const val MAX_PREVIOUS_SESSIONS = 64
    private const val MAX_SESSION_ID_BYTES = 64
    private const val MAX_DEVICES = 1024

    class LocalIdentity(val address: PeerAddress, val registrationId: Int, val identity: DeviceIdentity)

    // ------------------------------------------------------------ SessionRecord

    fun encodeSessionRecord(record: SessionRecord): ByteArray {
        val w = BinaryWriter(1024)
        try {
            w.u8(SESSION_VERSION)
            writeState(w, record.current)
            w.u16(record.previous.size)
            record.previous.forEach { writeState(w, it) }
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeSessionRecord(bytes: ByteArray): SessionRecord =
        decoding {
            val r = BinaryReader(bytes)
            val version = r.versionValue()
            if (version !in VERSION..SESSION_VERSION) throw ProtocolError.MalformedPacket()
            val acquired = ArrayList<SecretBytes>()
            try {
                val current = readState(r, acquired, version)
                val count = r.u16()
                if (count > MAX_PREVIOUS_SESSIONS) throw ProtocolError.MalformedPacket()
                val previous = ArrayList<SessionState>(count)
                repeat(count) { previous += readState(r, acquired, version) }
                r.requireFullyConsumed()
                SessionRecord(current, previous)
            } catch (t: Throwable) {
                acquired.forEach { it.wipe() }
                throw t
            }
        }

    private fun writeState(w: BinaryWriter, s: SessionState) {
        w.lengthPrefixed(s.sessionId.encodeToByteArray())
        w.peerAddress(s.remote)
        w.u32(s.remoteRegistrationId.toLong())
        w.bytes(s.localIdentityDhKey.copyBytes())
        w.bytes(s.remoteIdentityDhKey.copyBytes())
        w.optionalKey(s.baseKey)
        s.rootKey.withBytes { w.bytes(it) }
        s.dhSelf.privateKey.withBytes { w.bytes(it) }
        w.bytes(s.dhSelf.publicKey.copyBytes())
        w.optionalKey(s.dhRemote)
        w.chain(s.sendChain)
        w.chain(s.recvChain)
        w.u64(s.previousSendChainLength)
        w.pending(s.pending)
        w.postQuantum(s.postQuantum)
    }

    private fun readState(r: BinaryReader, acquired: MutableList<SecretBytes>, version: Int): SessionState {
        fun secret(): SecretBytes = SecretBytes.adopt(r.bytes(KEY)).also { acquired += it }
        val sessionId = r.sessionId()
        val remote = r.peerAddress()
        val remoteRegistrationId = r.nonNegativeInt()
        val localIdentityDh = PublicKeyBytes(r.bytes(KEY))
        val remoteIdentityDh = PublicKeyBytes(r.bytes(KEY))
        val baseKey = r.optionalKey()
        val rootKey = secret()
        val dhSelfPrivate = secret()
        val dhSelf = KeyPairBytes(dhSelfPrivate, PublicKeyBytes(r.bytes(KEY)))
        val dhRemote = r.optionalKey()
        val sendChain = r.chain(acquired)
        val recvChain = r.chain(acquired)
        val previousSendChainLength = r.u64()
        val pending = r.pending(version)
        val postQuantum = if (version >= 3) r.postQuantum(acquired) else null
        return SessionState(
            sessionId, remote, remoteRegistrationId, localIdentityDh, remoteIdentityDh, baseKey,
            rootKey, dhSelf, dhRemote, sendChain, recvChain, previousSendChainLength, pending,
            postQuantum,
        )
    }

    // ------------------------------------------------------------ prekeys

    fun encodeSignedPreKey(record: SignedPreKeyRecord): ByteArray {
        val mlKem = record.lastResortMlKem
        val w = BinaryWriter(if (mlKem == null) 192 else 192 + ML_KEM_PRIVATE + ML_KEM_PUBLIC + SIGNATURE)
        try {
            w.u8(if (mlKem == null) VERSION else SIGNED_PREKEY_VERSION_ML_KEM)
            w.u32(record.id.toLong())
            record.keyPair.privateKey.withBytes { w.bytes(it) }
            w.bytes(record.keyPair.publicKey.copyBytes())
            w.u64(record.timestampMillis)
            w.bytes(record.signature)
            if (mlKem != null) {
                mlKem.keyPair.privateKey.withBytes { w.bytes(it) }
                w.bytes(mlKem.keyPair.publicKey.copyBytes())
                w.bytes(mlKem.signature)
            }
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeSignedPreKey(bytes: ByteArray): SignedPreKeyRecord =
        decoding {
            val r = BinaryReader(bytes)
            val version = r.versionValue()
            if (version !in VERSION..SIGNED_PREKEY_VERSION_ML_KEM) throw ProtocolError.MalformedPacket()
            val id = r.nonNegativeInt()
            val priv = r.bytes(KEY)
            var mlKemPriv: ByteArray? = null
            try {
                val pub = PublicKeyBytes(r.bytes(KEY))
                val timestamp = r.u64()
                val signature = r.bytes(SIGNATURE)
                val mlKem = if (version == VERSION) {
                    null
                } else {
                    val mlKemPrivate = r.bytes(ML_KEM_PRIVATE).also { mlKemPriv = it }
                    val mlKemPublic = MlKem768PublicKey(r.bytes(ML_KEM_PUBLIC))
                    LastResortMlKemPreKey(
                        MlKem768KeyPair(mlKemPublic, SecretBytes.adopt(mlKemPrivate)), r.bytes(SIGNATURE),
                    )
                }
                r.requireFullyConsumed()
                SignedPreKeyRecord(id, KeyPairBytes(SecretBytes.adopt(priv), pub), timestamp, signature, mlKem)
            } catch (t: Throwable) {
                priv.fill(0)
                mlKemPriv?.fill(0)
                throw t
            }
        }

    fun encodeOneTimePreKey(record: OneTimePreKeyRecord): ByteArray {
        val w = BinaryWriter(96)
        try {
            w.u8(VERSION)
            w.u32(record.id.toLong())
            record.keyPair.privateKey.withBytes { w.bytes(it) }
            w.bytes(record.keyPair.publicKey.copyBytes())
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeOneTimePreKey(bytes: ByteArray): OneTimePreKeyRecord =
        decoding {
            val r = BinaryReader(bytes)
            r.version()
            val id = r.nonNegativeInt()
            val priv = r.bytes(KEY)
            try {
                val pub = PublicKeyBytes(r.bytes(KEY))
                r.requireFullyConsumed()
                OneTimePreKeyRecord(id, KeyPairBytes(SecretBytes.adopt(priv), pub))
            } catch (t: Throwable) {
                priv.fill(0)
                throw t
            }
        }

    fun encodeOneTimeMlKemPreKey(record: OneTimeMlKemPreKeyRecord): ByteArray {
        val w = BinaryWriter(1 + 4 + ML_KEM_PRIVATE + ML_KEM_PUBLIC)
        try {
            w.u8(VERSION)
            w.u32(record.id.toLong())
            record.keyPair.privateKey.withBytes { w.bytes(it) }
            w.bytes(record.keyPair.publicKey.copyBytes())
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeOneTimeMlKemPreKey(bytes: ByteArray): OneTimeMlKemPreKeyRecord =
        decoding {
            val r = BinaryReader(bytes)
            r.version()
            val id = r.nonNegativeInt()
            val priv = r.bytes(ML_KEM_PRIVATE)
            try {
                val pub = MlKem768PublicKey(r.bytes(ML_KEM_PUBLIC))
                r.requireFullyConsumed()
                OneTimeMlKemPreKeyRecord(id, MlKem768KeyPair(pub, SecretBytes.adopt(priv)))
            } catch (t: Throwable) {
                priv.fill(0)
                throw t
            }
        }

    // ------------------------------------------------------------ identities

    fun encodeLocalIdentity(address: PeerAddress, registrationId: Int, identity: DeviceIdentity): ByteArray {
        val w = BinaryWriter(384)
        try {
            w.u8(IDENTITY_VERSION)
            w.peerAddress(address)
            w.u32(registrationId.toLong())
            writeIdentityPair(w, identity.keys)
            w.bytes(identity.certificate.accountKey.key.copyBytes())
            w.bytes(identity.certificate.signature)
            val account = identity.account
            if (account == null) {
                w.u8(0)
            } else {
                w.u8(1)
                account.signing.privateKey.withBytes { w.bytes(it) }
            }
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeLocalIdentity(bytes: ByteArray): LocalIdentity =
        decoding {
            val r = BinaryReader(bytes)
            if (r.versionValue() != IDENTITY_VERSION) throw ProtocolError.MalformedPacket()
            val address = r.peerAddress()
            val registrationId = r.nonNegativeInt()
            val keys = readIdentityPair(r)
            var account: AccountKeyPair? = null
            try {
                val accountKey = AccountPublicKey(PublicKeyBytes(r.bytes(KEY)))
                val certificate = DeviceCertificate(accountKey, r.bytes(SIGNATURE))
                account = when (r.u8()) {
                    0 -> null
                    1 -> AccountKeyPair(KeyPairBytes(SecretBytes.adopt(r.bytes(KEY)), accountKey.key))
                    else -> throw ProtocolError.MalformedPacket()
                }
                r.requireFullyConsumed()
                LocalIdentity(address, registrationId, DeviceIdentity(keys, certificate, account))
            } catch (t: Throwable) {
                keys.close()
                account?.close()
                throw t
            }
        }

    fun encodeIdentityPair(identity: IdentityKeyPair): ByteArray {
        val w = BinaryWriter(160)
        try {
            w.u8(VERSION)
            writeIdentityPair(w, identity)
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeIdentityPair(bytes: ByteArray): IdentityKeyPair =
        decoding {
            val r = BinaryReader(bytes)
            r.version()
            val identity = readIdentityPair(r)
            try {
                r.requireFullyConsumed()
            } catch (t: Throwable) {
                identity.close()
                throw t
            }
            identity
        }

    private fun writeIdentityPair(w: BinaryWriter, identity: IdentityKeyPair) {
        identity.signing.privateKey.withBytes { w.bytes(it) }
        w.bytes(identity.signing.publicKey.copyBytes())
        identity.dh.privateKey.withBytes { w.bytes(it) }
        w.bytes(identity.dh.publicKey.copyBytes())
    }

    private fun readIdentityPair(r: BinaryReader): IdentityKeyPair {
        val signingPrivate = r.bytes(KEY)
        var dhPrivate: ByteArray? = null
        try {
            val signingPublic = PublicKeyBytes(r.bytes(KEY))
            val dh = r.bytes(KEY).also { dhPrivate = it }
            val dhPublic = PublicKeyBytes(r.bytes(KEY))
            val pair = IdentityKeyPair(
                KeyPairBytes(SecretBytes.adopt(signingPrivate), signingPublic),
                KeyPairBytes(SecretBytes.adopt(dh), dhPublic),
            )
            dhPrivate = null
            return pair
        } catch (t: Throwable) {
            signingPrivate.fill(0)
            dhPrivate?.fill(0)
            throw t
        }
    }

    fun encodeRemoteIdentity(account: AccountPublicKey): ByteArray {
        val w = BinaryWriter(48)
        w.u8(IDENTITY_VERSION)
        w.bytes(account.key.copyBytes())
        return w.toByteArray()
    }

    fun decodeRemoteIdentity(bytes: ByteArray): AccountPublicKey =
        decoding {
            val r = BinaryReader(bytes)
            if (r.versionValue() != IDENTITY_VERSION) throw ProtocolError.MalformedPacket()
            val account = AccountPublicKey(PublicKeyBytes(r.bytes(KEY)))
            r.requireFullyConsumed()
            account
        }

    // ------------------------------------------------------------ devices

    fun encodeDevices(devices: List<DeviceInfo>): ByteArray {
        require(devices.size <= MAX_DEVICES) { "too many devices" }
        val w = BinaryWriter(16 + 8 * devices.size)
        w.u8(VERSION)
        w.u16(devices.size)
        devices.forEach {
            w.u32(it.deviceId.toLong())
            w.u32(it.registrationId.toLong())
        }
        return w.toByteArray()
    }

    fun decodeDevices(bytes: ByteArray): List<DeviceInfo> =
        decoding {
            val r = BinaryReader(bytes)
            r.version()
            val count = r.u16()
            if (count > MAX_DEVICES) throw ProtocolError.MalformedPacket()
            val devices = List(count) { DeviceInfo(r.nonNegativeInt(), r.nonNegativeInt()) }
            r.requireFullyConsumed()
            devices
        }

    // ------------------------------------------------------------ reader/writer helpers

    private fun BinaryReader.version() {
        if (versionValue() != VERSION) throw ProtocolError.MalformedPacket()
    }

    private fun BinaryReader.versionValue(): Int = u8()

    private fun BinaryReader.sessionId(): String {
        val raw = lengthPrefixed(MAX_SESSION_ID_BYTES)
        if (raw.isEmpty()) throw ProtocolError.MalformedPacket()
        return try {
            raw.decodeToString(throwOnInvalidSequence = true)
        } catch (e: CharacterCodingException) {
            throw ProtocolError.MalformedPacket(e)
        }
    }

    private fun BinaryWriter.optionalKey(key: PublicKeyBytes?) {
        if (key == null) {
            u8(0)
        } else {
            u8(1)
            bytes(key.copyBytes())
        }
    }

    private fun BinaryReader.optionalKey(): PublicKeyBytes? =
        when (u8()) {
            0 -> null
            1 -> PublicKeyBytes(bytes(KEY))
            else -> throw ProtocolError.MalformedPacket()
        }

    private fun BinaryWriter.chain(chain: RatchetChain?) {
        if (chain == null) {
            u8(0)
        } else {
            u8(1)
            chain.withKeyBytes { bytes(it) }
            u64(chain.counter)
        }
    }

    private fun BinaryReader.chain(acquired: MutableList<SecretBytes>): RatchetChain? =
        when (u8()) {
            0 -> null
            1 -> {
                val key = SecretBytes.adopt(bytes(KEY)).also { acquired += it }
                RatchetChain(key, u64())
            }
            else -> throw ProtocolError.MalformedPacket()
        }

    private fun BinaryWriter.pending(pending: PendingPreKey?) {
        if (pending == null) {
            u8(0)
            return
        }
        u8(1)
        bytes(pending.ephemeralKey.copyBytes())
        u32(pending.signedPreKeyId.toLong())
        val otp = pending.oneTimePreKeyId
        if (otp == null) {
            u8(0)
        } else {
            u8(1)
            u32(otp.toLong())
        }
        bytes(pending.signature)
        u32(pending.registrationId.toLong())
        u8(pending.handshakeVersion)
        optional(pending.oneTimeMlKemPreKeyId) { u32(it.toLong()) }
        optional(pending.oneTimeMlKemCiphertext) { bytes(it) }
    }

    private fun BinaryReader.pending(version: Int): PendingPreKey? =
        when (u8()) {
            0 -> null
            1 -> {
                val ephemeral = PublicKeyBytes(bytes(KEY))
                val signedPreKeyId = nonNegativeInt()
                val oneTime: Int? = when (u8()) {
                    0 -> null
                    1 -> nonNegativeInt()
                    else -> throw ProtocolError.MalformedPacket()
                }
                val signature = bytes(SIGNATURE)
                val registrationId = nonNegativeInt()
                val handshakeVersion: Int
                val mlKemId: Int?
                val mlKemCiphertext: ByteArray?
                if (version >= 3) {
                    handshakeVersion = u8()
                    mlKemId = optional { nonNegativeInt() }
                    mlKemCiphertext = optional { bytes(MlKem768Encapsulation.CIPHERTEXT_SIZE) }
                } else {
                    val mlKem = if (version == 2) {
                        optional { Pair(nonNegativeInt(), bytes(MlKem768Encapsulation.CIPHERTEXT_SIZE)) }
                    } else {
                        null
                    }
                    handshakeVersion = if (mlKem == null) ProtocolVersion.V1 else ProtocolVersion.V2
                    mlKemId = mlKem?.first
                    mlKemCiphertext = mlKem?.second
                }
                PendingPreKey(
                    ephemeral, signedPreKeyId, oneTime, signature, registrationId,
                    mlKemId, mlKemCiphertext, handshakeVersion,
                )
            }
            else -> throw ProtocolError.MalformedPacket()
        }

    private fun BinaryWriter.postQuantum(ratchet: PostQuantumRatchet?) {
        optional(ratchet) { pq ->
            pq.header.writeTo(this)
            optional(pq.selfKey) { key ->
                key.privateKey.withBytes { bytes(it) }
                bytes(key.publicKey.copyBytes())
            }
            optional(pq.remoteKey) { bytes(it.copyBytes()) }
            u32(pq.chainsSinceKey.toLong())
        }
    }

    private fun BinaryReader.postQuantum(acquired: MutableList<SecretBytes>): PostQuantumRatchet? =
        optional {
            PostQuantumRatchet(
                header = PostQuantumHeader.read(this),
                selfKey = optional {
                    val privateKey = SecretBytes.adopt(bytes(ML_KEM_PRIVATE)).also { acquired += it }
                    MlKem768KeyPair(MlKem768PublicKey(bytes(ML_KEM_PUBLIC)), privateKey)
                },
                remoteKey = optional { MlKem768PublicKey(bytes(ML_KEM_PUBLIC)) },
                chainsSinceKey = nonNegativeInt(),
            )
        }

    private inline fun <T : Any> BinaryWriter.optional(value: T?, write: (T) -> Unit) {
        u8(if (value == null) 0 else 1)
        if (value != null) write(value)
    }

    private inline fun <T : Any> BinaryReader.optional(read: () -> T): T? =
        when (u8()) {
            0 -> null
            1 -> read()
            else -> throw ProtocolError.MalformedPacket()
        }
}
