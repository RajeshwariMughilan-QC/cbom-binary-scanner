# Architecture Decision Records

One file per non-obvious, durable decision — what was decided and why, so the reasoning
survives past whichever conversation produced it. Numbered sequentially; never renumbered
or deleted, only superseded (a superseding ADR says so explicitly and links back).

- [0001 — Phase plan](0001-phase-plan.md) — standalone greenfield build, phase order and rationale.
- [0002 — Requirements audit of QDrishti](0002-requirements-audit-of-qdrishti.md) — what the
  new evidence schema must be a superset of, and why two named source documents were
  substituted with a direct code audit.
- [0003 — Engineering standards](0003-engineering-standards.md) — CI, typing, coverage,
  package naming, and the Phase 0 corpus scope decision (OLLVM deferred to Phase 0b).
- [0004 — Managed-code resolver evidence](0004-managed-code-resolver-evidence.md) — real
  BouncyCastle jar findings grounding the Phase 5 cross-class resolver design (direct
  adjacency dominates, declaring-class-name is a real signal, divergent branches are real
  and must be traced beyond just `return` statements).
- [0005 — Correlator (M7) scope](0005-correlator-scope.md) — why Phase 6 implements
  four of the seven architecture-doc correlation rules (collapse, escalate, decompose,
  cross-module link) and explicitly defers the two (library-version constraint,
  contradiction-downgrade) that need M4/M5/N5 inputs this project hasn't built yet. Rule 1
  is superseded by ADR 0007.
- [0006 — CBOM emitter (M8) scope](0006-cbom-emitter-scope.md) — version-independent IR,
  the real CycloneDX 1.6/1.7 schema research this was grounded in, and why certificate/
  protocol/related-crypto-material asset types stay deferred pending M4.
- [0007 — Composition fingerprinting (M5) scope](0007-composition-fingerprinting-scope.md) —
  nine native crypto-library fingerprint profiles plus BouncyCastle, real ground-truth
  corrections to the original plan (BoringSSL's discriminator, a toolchain-comment version
  collision), and correlator rule 1 (constrain by library version) wired for the first time.
