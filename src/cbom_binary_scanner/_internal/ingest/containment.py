"""Containment chain: where a file sits inside nested archives and images.

A typed chain, not an ad hoc string, so the correlator can query provenance
(e.g. find the `.so` a Java native method refers to) without re-parsing.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ContainmentChain:
    """Names from the top-level artifact down to one file.

    `("app.jar", "BOOT-INF/lib/bcprov.jar", "org/.../AESEngine.class")` renders as
    `app.jar!/BOOT-INF/lib/bcprov.jar!/org/.../AESEngine.class`."""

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
