// Fixture exercising the pattern the handoff doc calls out explicitly:
// Kotlin's compiler inserts `Intrinsics.checkNotNullParameter` calls between
// otherwise-adjacent bytecode instructions. A JVM analyzer whose adjacency
// window was tuned only against plain javac output can silently under-count
// call sites in Kotlin-compiled code. See:
//   cbom-scanner-development-context.md §8 ("Build the evaluation corpus")
//   docs/decisions/0002-requirements-audit-of-qdrishti.md (adjacency-binding invariant)
//
// `encrypt` below takes a non-null parameter, which is exactly the shape
// that triggers the inserted null-check call between the `ldc "AES/GCM/NoPadding"`
// and the `invokestatic Cipher.getInstance` bytecode this fixture is meant to test.

import javax.crypto.Cipher

class CryptoUsage {
    fun encrypt(keyAlias: String): Cipher {
        return Cipher.getInstance("AES/GCM/NoPadding")
    }

    fun decryptWith(mode: String): Cipher {
        // Non-literal factory argument — deliberately left unresolved by any
        // static analyzer that doesn't trace the caller; exercises the
        // reflection/unresolved-call honesty path (Phase 5) rather than the
        // resolved-call path `encrypt` above exercises.
        return Cipher.getInstance(mode)
    }
}
