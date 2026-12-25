package org.mette.protocol.domain.session

import org.mette.crypto.KeyPairBytes
import org.mette.crypto.ProtocolVersion
import org.mette.crypto.PublicKeyBytes
import org.mette.crypto.SecretBytes
import org.mette.protocol.PeerAddress
import org.mette.protocol.ProtocolEngine
import org.mette.protocol.wire.WirePacket

/**
 * Състояние на Double Ratchet за една сесия (spec: RK, DHs, DHr, CKs, CKr, PN; Ns/Nr са броячите на веригите).
 * Мутира се САМО върху копие ([copy]) и се записва след успешна автентикация — виж [ProtocolEngine].
 */
public class SessionState(
    public val sessionId: String,
    public val remote: PeerAddress,
    /** registrationId на отдалеченото устройство към момента на handshake (за откриване на пререгистрация). */
    public val remoteRegistrationId: Int,
    public val localIdentityDhKey: PublicKeyBytes,
    public val remoteIdentityDhKey: PublicKeyBytes,
    /** X3DH ефемерният ключ на инициатора — разпознава повторно доставено първо съобщение. */
    public val baseKey: PublicKeyBytes?,
    rootKey: SecretBytes,
    dhSelf: KeyPairBytes,
    dhRemote: PublicKeyBytes?,
    sendChain: RatchetChain?,
    recvChain: RatchetChain?,
    previousSendChainLength: Long,
    pending: PendingPreKey?,
    postQuantum: PostQuantumRatchet? = null,
) : AutoCloseable {
    init {
        require(pending == null || (pending.handshakeVersion == ProtocolVersion.V3) == (postQuantum != null)) {
            "pending handshake does not match the session version"
        }
    }

    public var rootKey: SecretBytes = rootKey
        internal set

    public var dhSelf: KeyPairBytes = dhSelf
        internal set

    public var dhRemote: PublicKeyBytes? = dhRemote
        internal set

    public var sendChain: RatchetChain? = sendChain
        internal set

    public var recvChain: RatchetChain? = recvChain
        internal set

    /** PN: дължина на предишната изпращаща верига (отива в header-а). */
    public var previousSendChainLength: Long = previousSendChainLength
        internal set

    public var pending: PendingPreKey? = pending
        internal set

    /** Има го точно във V3 сесиите. */
    public var postQuantum: PostQuantumRatchet? = postQuantum
        internal set

    /** Версията на [WirePacket] в тази сесия: V1 (след V1/V2 handshake) или V3. Не се променя. */
    public val version: Int get() = if (postQuantum == null) ProtocolVersion.V1 else ProtocolVersion.V3

    /** Дълбоко копие (всички тайни се копират). */
    public fun copy(): SessionState =
        SessionState(
            sessionId, remote, remoteRegistrationId, localIdentityDhKey, remoteIdentityDhKey, baseKey,
            rootKey.copy(),
            KeyPairBytes(dhSelf.privateKey.copy(), dhSelf.publicKey),
            dhRemote,
            sendChain?.copy(),
            recvChain?.copy(),
            previousSendChainLength,
            pending,
            postQuantum?.copy(),
        )

    /**
     * Копие за архива, без [pending]: архивирана сесия изпраща отново едва след като успешно дешифрира съобщение, а то
     * и без това изчиства [pending]. Спестява над 1 KB на V3 сесия при всяко четене и запис на записа.
     */
    internal fun archivedCopy(): SessionState = copy().also { it.pending = null }

    override fun close() {
        rootKey.wipe()
        dhSelf.close()
        sendChain?.close()
        recvChain?.close()
        postQuantum?.close()
    }
}
