"""The containment graph — where a file sits inside nested archives/images.

Modelled as a typed chain rather than a string assembled ad hoc per format
A first-class type lets the correlator (Phase 6) query provenance — e.g.
"find the specific .so this Java native-delegation task refers to, in the
same containment chain" (architecture doc §11, correlation rule 4) — without
parsing a string back apart.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ContainmentChain:
    """An ordered sequence of names from the top-level input artifact down to
    a specific file — e.g. ``("app.jar", "BOOT-INF/lib/bcprov.jar",
    "org/.../AESEngine.class")`` renders as
    ``app.jar!/BOOT-INF/lib/bcprov.jar!/org/.../AESEngine.class``, matching
    the architecture doc's own containment-chain example (§4)."""

    parts: tuple[str, ...]

    @staticmethod
    def root(name: str) -> ContainmentChain:
        return ContainmentChain((name,))

    def descend(self, member_name: str) -> ContainmentChain:
        return ContainmentChain((*self.parts, member_name))

    @property
    def depth(self) -> int:
        """Nesting depth below the root artifact — 0 for the root itself."""
        return len(self.parts) - 1

    def as_tuple(self) -> tuple[str, ...]:
        """The form :class:`EvidenceRecord.containment_chain` stores."""
        return self.parts

    def render(self) -> str:
        if not self.parts:
            return ""
        rendered = self.parts[0]
        for part in self.parts[1:]:
            rendered += f"!/{part}"
        return rendered

    def __str__(self) -> str:
        return self.render()
