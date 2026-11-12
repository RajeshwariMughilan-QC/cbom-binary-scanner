"""JVM archive metadata: the `META-INF/` files every jar carries, and the libraries they name.

Two uses:
* They are known files, not unreadable ones. Routing `META-INF/MANIFEST.MF` to "no known format"
  raised an `unrecognizedFormat` gap on every jar, so every jar scan read as incomplete.
* They identify bundled libraries. Maven writes `META-INF/maven/<group>/<artifact>/pom.properties`
  into every artifact it builds, and a shaded (uber) jar keeps one per library it absorbed. A
  nested jar (`WEB-INF/lib/x.jar`, `BOOT-INF/lib/x.jar`) without one is named by its manifest's
  OSGi bundle or implementation headers.

Text parsing only, bounded by the extractor's per-file limits; nothing is executed.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from cbom_binary_scanner._internal.evidence import Confidence

if TYPE_CHECKING:  # composition.scanner imports the router, which imports this module
    from cbom_binary_scanner._internal.composition.scanner import LibraryFingerprint

MANIFEST = "META-INF/MANIFEST.MF"
_POM_PROPERTIES = re.compile(r"^META-INF/maven/[^/]+/[^/]+/pom\.(properties|xml)$")
# Plain-text metadata a jar build writes: the index, the service registrations, signature
# manifests (`*.SF`; the binary `*.RSA`/`*.DSA`/`*.EC` blocks are left to the certificate
# reader), module/licence text, Spring's metadata, Gradle's module file.
_OTHER_METADATA = re.compile(
    r"^META-INF/("
    r"INDEX\.LIST|services/[^/]+|[^/]+\.SF|"
    r"(LICENSE|LICENCE|NOTICE|DEPENDENCIES|COPYRIGHT|README)[^/]*|"
    r"versions/\d+/module-info\.class|"
    r"spring[^/]*\.(factories|handlers|schemas|tooling|components)|"
    r"[^/]+\.kotlin_module|gradle/[^/]+|proguard/[^/]+|native-image/.+"
    r")$",
    re.IGNORECASE,
)
# Java EE / Jakarta deployment descriptors: wiring, never algorithm choices. A Spring Security
# XML or a TLS connector config is a different file and still reaches the config reader.
_DEPLOYMENT_DESCRIPTORS = frozenset(
    {
        "WEB-INF/web.xml",
        "META-INF/application.xml",
        "META-INF/ejb-jar.xml",
        "META-INF/persistence.xml",
        "META-INF/beans.xml",
        "WEB-INF/beans.xml",
    }
)


def member_of(display_name: str) -> str:
    """The archive-member path: `app.war!/WEB-INF/lib/x.jar!/META-INF/MANIFEST.MF` ->
    `META-INF/MANIFEST.MF`. A name with no `!/` is a file on disk, not a member."""
    return display_name.rsplit("!/", 1)[1] if "!/" in display_name else ""


def is_jar_metadata(display_name: str) -> bool:
    """True for a jar's `META-INF/` bookkeeping file (known, and nothing to analyse as code)."""
    member = member_of(display_name)
    return (
        member == MANIFEST
        or member in _DEPLOYMENT_DESCRIPTORS
        or _POM_PROPERTIES.match(member) is not None
        or _OTHER_METADATA.match(member) is not None
    )


def is_pom_properties(member: str) -> bool:
    return member.startswith("META-INF/maven/") and member.endswith("/pom.properties")


def _properties(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!" or "=" not in line:
            continue
        key, _, value = line.partition("=")
        values[key.strip()] = value.strip()
    return values


def _manifest(text: str) -> dict[str, str]:
    """Main-section headers. A line starting with one space continues the previous line."""
    headers: dict[str, str] = {}
    last: str | None = None
    for raw in text.splitlines():
        if not raw:
            break  # the main section ends at the first blank line
        if raw.startswith(" ") and last is not None:
            headers[last] += raw[1:]
            continue
        key, sep, value = raw.partition(":")
        if sep:
            last = key.strip()
            headers[last] = value.strip()
    return headers


def library_from_pom_properties(data: bytes) -> LibraryFingerprint | None:
    from cbom_binary_scanner._internal.composition.scanner import LibraryFingerprint

    values = _properties(data.decode("utf-8", errors="replace"))
    group, artifact, version = (values.get(k, "") for k in ("groupId", "artifactId", "version"))
    if not artifact:
        return None
    return LibraryFingerprint(
        name=f"{group}:{artifact}" if group else artifact,
        ecosystem="maven",
        version=version or None,
        # Maven writes the file from the build's own coordinates.
        confidence=Confidence.VERY_HIGH,
        source="pom_properties",
    )


def library_from_manifest(data: bytes) -> LibraryFingerprint | None:
    from cbom_binary_scanner._internal.composition.scanner import LibraryFingerprint

    headers = _manifest(data.decode("utf-8", errors="replace"))
    name = (
        (headers.get("Bundle-SymbolicName", "").split(";", 1)[0].strip())
        or headers.get("Implementation-Title", "")
        or headers.get("Automatic-Module-Name", "")
    )
    if not name:
        return None
    version = headers.get("Bundle-Version") or headers.get("Implementation-Version") or None
    return LibraryFingerprint(
        name=name,
        ecosystem="maven",
        version=version,
        # Headers are written by whoever built the jar, and repackagers sometimes copy them.
        confidence=Confidence.HIGH,
        source="jar_manifest",
    )


def bundled_libraries(
    members: list[tuple[str, bytes]], *, archive_is_subject: bool
) -> list[LibraryFingerprint]:
    """Libraries one archive declares, from its `META-INF/` files (`(member, bytes)` pairs).

    Every `pom.properties` names a library. The manifest is used only for a nested archive
    that has none -- the scanned jar's own manifest names the jar itself, not something in it."""
    found = [
        fp
        for member, data in members
        if is_pom_properties(member)
        for fp in [library_from_pom_properties(data)]
        if fp is not None
    ]
    if not found and not archive_is_subject:
        for member, data in members:
            if member == MANIFEST:
                fp = library_from_manifest(data)
                if fp is not None:
                    found.append(fp)
    return found
