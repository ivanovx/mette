package org.mette.protocol.domain.keys

/** Metadata for a stored signed prekey; contains no secret material. */
public class SignedPreKeyInfo(
    public val id: Int,
    public val timestampMillis: Long,
    /** Има резервен ML-KEM ключ (V3). */
    public val postQuantum: Boolean = false,
)
