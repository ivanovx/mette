package org.mette.protocol.domain.trust

import org.mette.protocol.domain.account.AccountPublicKey

public enum class TrustDecision {
    /** Не сме виждали идентичност за този потребител (TOFU). */
    FIRST_USE,

    /** Съвпада със запазената (и двата ключа). */
    TRUSTED,

    /** Различава се от запазената — изисква изрично решение, никога тихо презаписване. */
    UNTRUSTED_CHANGED_KEY,
    ;

    public companion object {
        /** Решение за ключа на акаунта [presented] спрямо запазения [known] (`null`, ако няма такава). */
        public fun of(known: AccountPublicKey?, presented: AccountPublicKey): TrustDecision = when {
            known == null -> FIRST_USE
            known == presented -> TRUSTED
            else -> UNTRUSTED_CHANGED_KEY
        }
    }
}
