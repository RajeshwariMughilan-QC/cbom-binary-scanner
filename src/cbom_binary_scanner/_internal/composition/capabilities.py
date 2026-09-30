"""Version -> algorithm-capability resolution over
``library_profiles.py``'s ``capability_cutovers`` table. Deliberately no
semver dependency: the real cutover set is a handful of hand-citable
entries, so tuple-of-int comparison is honest and sufficient (see
docs/decisions/0007-composition-fingerprinting-scope.md)."""

from __future__ import annotations

import importlib.util
import re
from dataclasses import dataclass
from typing import Any

from cbom_binary_scanner._internal.composition.library_profiles import (
    ALL_LIBRARY_PROFILES,
    LibraryProfile,
)

# Best-effort: only the leading version numbers are used for comparison, so
# a real version string with a trailing qualifier (e.g. "1.1.1w") still
# resolves — none of this project's cited cutover versions carry one, but a
# version string this scanner reports might, since it's lifted verbatim
# from a compiled binary. The patch component is optional: NSS's own real
# version macro is two-component ("3.125", no patch digit — see
# library_profiles.py's NSS_PROFILE comment); a missing patch digit is
# treated as 0 for comparison purposes (NSS has no capability_cutovers
# entries to compare against today, so this never actually changes an
# outcome, but resolving a real version string honestly is still correct).
_VERSION_TUPLE_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?")


@dataclass(frozen=True)
class LibraryCapabilities:
    algorithms_present: frozenset[str]
    resolved: bool  # False when version is None, unparseable, or the
    # library name isn't in ALL_LIBRARY_PROFILES — never a guessed default.


_UNRESOLVED = LibraryCapabilities(algorithms_present=frozenset(), resolved=False)


def _parse_version_tuple(version: str) -> tuple[int, int, int] | None:
    match = _VERSION_TUPLE_RE.match(version)
    if match is None:
        return None
    patch = match.group(3)
    return (int(match.group(1)), int(match.group(2)), int(patch) if patch is not None else 0)


def _profile_by_name(name: str) -> LibraryProfile | None:
    for profile in ALL_LIBRARY_PROFILES:
        if profile.name == name:
            return profile
    return None


def capabilities_for(name: str, version: str | None) -> LibraryCapabilities:
    """Walks ``capability_cutovers`` in ascending ``version_floor`` order,
    unioning ``algorithms_added`` for every cutover ``version`` meets or
    exceeds. ``version=None`` (a symbol-only fingerprint, per scanner.py)
    always returns ``resolved=False`` — never assumes latest or earliest."""
    if version is None:
        return _UNRESOLVED

    profile = _profile_by_name(name)
    if profile is None:
        return _UNRESOLVED

    parsed = _parse_version_tuple(version)
    if parsed is None:
        return _UNRESOLVED

    algorithms: set[str] = set()
    for cutover in sorted(profile.capability_cutovers, key=lambda c: c.version_floor):
        if parsed >= cutover.version_floor:
            algorithms.update(cutover.algorithms_added)

    return LibraryCapabilities(algorithms_present=frozenset(algorithms), resolved=True)


@dataclass(frozen=True)
class EngineCapability:
    name: str
    available: bool
    extra_name: str
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "available": self.available,
            "extra_name": self.extra_name,
            "description": self.description,
        }


@dataclass(frozen=True)
class HostCapabilitiesManifest:
    engines: tuple[EngineCapability, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "engines": [engine.to_dict() for engine in self.engines],
            "all_extras_available": all(engine.available for engine in self.engines),
        }


_ENGINE_SPECS = (
    ("lief", "macho", "Mach-O binary format parsing and native symbol extraction"),
    ("androguard", "android", "Android DEX bytecode and Keystore factory resolution"),
    ("frida", "dynamic", "Frida runtime API instrumentation and dynamic hooking"),
    ("cryptography", "certs", "X.509 certificate and PKCS12 keystore parsing"),
    # The pyjks distribution installs its module as `jks`, not `pyjks`.
    ("jks", "certs", "Java KeyStore (JKS) binary parsing"),
    ("yaml", "certs", "Spring Security YAML configuration parsing"),
    ("rpmfile", "archives", "RPM package extraction"),
    ("pycdlib", "archives", "ISO 9660 disk image extraction"),
    ("zstandard", "archives", "Zstandard streaming decompression"),
    ("defusedxml", "core", "XML security parser (XXE protection)"),
    ("yara", "core", "YARA signature scanning"),
)


def get_host_capabilities_manifest() -> HostCapabilitiesManifest:
    """Probes the host Python environment for optional dependency engines and
    returns a diagnostic capabilities manifest."""
    capabilities: list[EngineCapability] = []
    for mod_name, extra_name, description in _ENGINE_SPECS:
        available = importlib.util.find_spec(mod_name) is not None
        capabilities.append(
            EngineCapability(
                name=mod_name,
                available=available,
                extra_name=extra_name,
                description=description,
            )
        )
    return HostCapabilitiesManifest(engines=tuple(capabilities))
