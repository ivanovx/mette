package org.mette.protocol

import org.mette.crypto.SecretBytes

/** Ключ за съобщение с номер [number]; [seed] се разгръща през [RatchetKdf.expandMessageKey]. */
public class ChainMessage(public val number: Long, public val seed: SecretBytes)
