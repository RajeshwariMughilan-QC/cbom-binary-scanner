"""Tests for Go `buildinfo` parsing (dossier 0003).

The thing most worth testing here is not the struct decoding — it is
**polarity**. `tls3des=1` weakens and `x509rsacrt=0` weakens; reading the digit
instead of consulting the table inverts the meaning of every setting whose
secure default is `1`. So the table is exercised in both directions, and the
surfacing rule (does this setting mint an algorithm asset, or not?) is tested
separately from the decoding.

Synthetic fixtures; `test_go_buildinfo_corpus.py` runs the same parser against
the 16 real binaries.
"""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.native.go_buildinfo import (
    GoBuildInfoEncoding,
    GoDebugFinding,
    GoDebugSurface,
    read_build_info,
)

_MAGIC = b"\xff Go buildinf:"
_ALIGN = 16
_HEADER = 32
_SENTINEL_HEAD = b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2"
_SENTINEL_TAIL = b"\xf92C1\x86\x18 r\x00\x82B\x10A\x16\xd8\xf2"


def _uvarint(value: int) -> bytes:
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _build(
    *,
    toolchain: str = "go1.24.7",
    module_lines: tuple[str, ...] = (),
    inline: bool = True,
    ptr_size: int = 8,
    big_endian: bool = False,
    prefix_len: int = _ALIGN * 3,
    misalign: bool = False,
    sentinels: bool = True,
) -> bytes:
    """A buildinfo blob laid out the way cmd/link writes one.

    The module block is wrapped in the 16-byte sentinels `cmd/go` writes and
    which the stdlib validates before stripping — `mod[-17] == '\\n'` is part
    of that contract, so the trailing newline is not decorative.
    """
    flags = (0x2 if inline else 0x0) | (0x1 if big_endian else 0x0)
    header = bytearray(_MAGIC)
    header.append(ptr_size)
    header.append(flags)
    header.extend(b"\x00" * (_HEADER - len(header)))

    body = b""
    if inline:
        block = "\n".join(module_lines)
        if block:
            block += "\n"
        raw = block.encode("utf-8")
        modinfo = _SENTINEL_HEAD + raw + _SENTINEL_TAIL if sentinels else raw
        body = _uvarint(len(toolchain)) + toolchain.encode() + _uvarint(len(modinfo)) + modinfo

    prefix = b"\x00" * (prefix_len + (1 if misalign else 0))
    return prefix + bytes(header) + body


def test_reads_the_toolchain_version() -> None:
    info = read_build_info(_build(toolchain="go1.24.7"))

    assert info is not None
    assert info.encoding is GoBuildInfoEncoding.INLINE
    assert info.toolchain == "go1.24.7"
    assert info.ptr_size == 8
    assert info.little_endian is True


def test_reads_the_main_module_and_every_dependency_with_its_version() -> None:
    info = read_build_info(
        _build(
            module_lines=(
                "path\tk8s.io/kubernetes/cmd/kubectl",
                "mod\tk8s.io/kubernetes\t(devel)",
                "dep\tgithub.com/blang/semver/v4\tv4.0.0",
                "dep\tgithub.com/cespare/xxhash/v2\tv2.3.0",
            )
        )
    )

    assert info is not None
    assert info.main_module is not None
    assert info.main_module.path == "k8s.io/kubernetes"
    assert info.main_module.is_main is True
    assert [(d.path, d.version) for d in info.dependencies] == [
        ("github.com/blang/semver/v4", "v4.0.0"),
        ("github.com/cespare/xxhash/v2", "v2.3.0"),
    ]


def test_a_replaced_module_reports_what_is_actually_linked() -> None:
    """A `=>` line supersedes the `dep` above it. Reporting the replaced-away
    version would name a dependency the binary does not contain."""
    info = read_build_info(
        _build(
            module_lines=(
                "dep\tgithub.com/upstream/lib\tv1.0.0",
                "=>\tgithub.com/fork/lib\tv1.0.1-patched",
            )
        )
    )

    assert info is not None
    assert [(d.path, d.version) for d in info.dependencies] == [
        ("github.com/fork/lib", "v1.0.1-patched")
    ]


def _godebug(settings: str) -> tuple[GoDebugFinding, ...]:
    info = read_build_info(_build(module_lines=(f"build\tDefaultGODEBUG={settings}",)))
    assert info is not None
    return info.godebug


@pytest.mark.parametrize(
    ("setting", "weak_value", "secure_value"),
    [
        # secure default is "0" — the weak direction is turning it ON
        ("tls3des", "1", "0"),
        ("tlsrsakex", "1", "0"),
        ("tls10server", "1", "0"),
        ("tlsunsafeekm", "1", "0"),
        ("tlssha1", "1", "0"),
        ("x509negativeserial", "1", "0"),
        # secure default is "1" — the weak direction is turning it OFF
        ("tlsmlkem", "0", "1"),
        ("rsa1024min", "0", "1"),
        ("x509rsacrt", "0", "1"),
        ("x509usepolicies", "0", "1"),
        ("x509sha256skid", "0", "1"),
        ("randseednop", "0", "1"),
    ],
)
def test_polarity_is_per_setting_not_per_digit(
    setting: str, weak_value: str, secure_value: str
) -> None:
    """Half of these weaken at `1` and half at `0`. A parser that treated the
    digit as the signal would be wrong about exactly half the table, and would
    look right on any test that only used the other half."""
    weak = _godebug(f"{setting}={weak_value}")
    secure = _godebug(f"{setting}={secure_value}")

    assert [f.setting for f in weak] == [setting]
    assert secure == ()  # the secure value is not a finding


def test_a_setting_that_enables_a_weak_algorithm_names_that_algorithm() -> None:
    findings = {f.setting: f for f in _godebug("tls3des=1,tlsrsakex=1")}

    assert findings["tls3des"].surface is GoDebugSurface.WEAK_ALGORITHM
    assert findings["tls3des"].algorithm == "3des"
    assert findings["tlsrsakex"].algorithm == "rsa"


def test_a_setting_that_disables_a_strong_algorithm_is_an_absence_claim() -> None:
    """`tlsmlkem=0` says post-quantum key exchange is OFF. Surfacing it as a
    WEAK_ALGORITHM would mint an `ml-kem` asset and report the exact opposite
    of what the binary does, so it gets its own surface and travels through
    `ProtocolConfig.disabled_features`."""
    findings = {f.setting: f for f in _godebug("tlsmlkem=0,tlskyber=0")}

    for setting in ("tlsmlkem", "tlskyber"):
        assert findings[setting].surface is GoDebugSurface.DISABLED_ALGORITHM
        assert "disabled" in findings[setting].meaning
        assert findings[setting].algorithm == "ml-kem"


def test_the_removal_release_is_carried_as_a_migration_deadline() -> None:
    """Four of these escape hatches disappear in Go 1.27, so those builds stop
    behaving the same way on upgrade — a deadline, not just a weakness."""
    findings = {f.setting: f for f in _godebug("tls3des=1,tlsrsakex=1,tlsmlkem=0")}

    assert findings["tls3des"].removed_in == "go1.27"
    assert findings["tlsrsakex"].removed_in == "go1.27"
    assert findings["tlsmlkem"].removed_in is None


def test_unrecognised_settings_are_ignored_rather_than_guessed_at() -> None:
    """The GODEBUG namespace is large and mostly unrelated to crypto. Inventing
    a meaning for an unknown key is how a confident wrong finding ships."""
    assert _godebug("asynctimerchan=1,httpmuxgo121=1,winsymlink=0,madeupsetting=0") == ()


def test_fips_mode_is_reported_when_on_and_ignored_when_off() -> None:
    on = read_build_info(_build(module_lines=("build\tDefaultGODEBUG=fips140=on",)))
    off = read_build_info(_build(module_lines=("build\tDefaultGODEBUG=fips140=off",)))

    assert on is not None
    assert off is not None
    assert on.fips_mode == "on"
    assert off.fips_mode is None


def test_the_pointer_encoding_is_reported_not_silently_empty() -> None:
    """Pre-1.18 stores virtual addresses of the strings; resolving them needs
    ELF/PE section parsing, which is out of scope. The contract is that the
    caller can tell "unreadable" from "nothing in it"."""
    info = read_build_info(_build(inline=False))

    assert info is not None
    assert info.encoding is GoBuildInfoEncoding.POINTER
    assert info.toolchain is None
    assert info.dependencies == ()
    assert info.dependencies_recorded is False


def test_a_vendored_build_records_zero_dependencies_and_says_so() -> None:
    """Zero dependencies is a real answer, not a parse failure. Collapsing the
    two would turn a vendored build into a coverage gap."""
    info = read_build_info(_build(module_lines=("build\t-buildmode=exe",)))

    assert info is not None
    assert info.dependencies == ()
    assert info.dependencies_recorded is True


def test_an_unaligned_magic_is_not_accepted() -> None:
    """The magic is 14 bytes and appears in Go's own compiler test data; the
    16-byte alignment is what makes the search safe, and the stdlib skips
    unaligned hits for the same reason."""
    assert read_build_info(_build(misalign=True)) is None


def test_a_module_block_without_the_sentinels_is_refused() -> None:
    """The wrappers are written by cmd/go. A block failing that check was not
    written by the module loader, so parsing whatever is there would be
    reading someone else's bytes as dependency data."""
    info = read_build_info(_build(module_lines=("dep\tx\tv1",), sentinels=False))

    assert info is not None
    assert info.dependencies == ()
    assert info.dependencies_recorded is False


def test_non_go_input_yields_nothing() -> None:
    assert read_build_info(b"\x7fELF" + b"not a go binary" * 500) is None
    assert read_build_info(b"") is None


def test_a_truncated_blob_yields_nothing_rather_than_partial_data() -> None:
    truncated = _build(module_lines=("dep\tx\tv1",))[:-40]

    assert read_build_info(truncated) is None


def test_only_crypto_modules_are_flagged_as_crypto_dependencies() -> None:
    """A Go build lists every dependency and most are not crypto. Emitting
    all 83 of a real kubectl's as crypto assets would turn a CBOM into an
    SBOM and bury the findings that matter."""
    info = read_build_info(
        _build(
            module_lines=(
                "dep\tgolang.org/x/crypto\tv0.17.0",
                "dep\tgithub.com/go-jose/go-jose/v4\tv4.0.1",
                "dep\tgithub.com/Azure/go-ansiterm\tv0.0.0-20230124172434",
                "dep\tgithub.com/cespare/xxhash/v2\tv2.3.0",
            )
        )
    )

    assert info is not None
    crypto = {d.path: d.version for d in info.dependencies if d.is_crypto}

    assert crypto == {
        "golang.org/x/crypto": "v0.17.0",
        "github.com/go-jose/go-jose/v4": "v4.0.1",
    }


def test_a_crypto_sounding_name_is_not_enough() -> None:
    """An allow-list, not a keyword match: a random-number helper and a
    config loader both contain the word and neither is a crypto library."""
    info = read_build_info(
        _build(
            module_lines=(
                "dep\tgithub.com/someone/cryptorand\tv1.0.0",
                "dep\tgithub.com/someone/encrypted-config\tv1.0.0",
            )
        )
    )

    assert info is not None
    assert [d for d in info.dependencies if d.is_crypto] == []
