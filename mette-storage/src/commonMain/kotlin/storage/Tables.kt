package org.mette.protocol.storage

internal object Tables {
    const val SESSIONS = "sessions"
    const val SESSION_INDEX = "session_index"
    const val SKIPPED = "skipped"
    const val SIGNED_PREKEYS = "signed_prekeys"
    const val ONE_TIME_PREKEYS = "onetime_prekeys"
    const val ONE_TIME_ML_KEM_PREKEYS = "onetime_mlkem_prekeys"
    const val PENDING_ONE_TIME_PREKEY_UPLOADS = "pending_onetime_prekey_uploads"
    const val PENDING_ONE_TIME_ML_KEM_UPLOADS = "pending_onetime_mlkem_uploads"
    const val ACCEPTED_HANDSHAKES = "accepted_handshakes"
    const val OUTBOX = "protocol_outbox"
    const val INBOX = "protocol_inbox"
    const val IDENTITY = "identity"
    const val REMOTE_IDENTITIES = "remote_identities"
    const val DEVICES = "devices"
    const val META = "meta"
}
