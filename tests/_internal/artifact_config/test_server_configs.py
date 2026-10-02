"""nginx, Apache httpd, HAProxy and OpenSSH configuration parsing (M4, dossier 0009).

The fixtures under `tests/fixtures/artifact_config/server/` are the benchmark shapes the
roadmap's W4 gate names: an nginx.conf with RC4-MD5 and DES-CBC3-SHA and TLS 1.0/1.1, an
sshd_config with `ssh-rsa` and `diffie-hellman-group1-sha1`. Includes are exercised against
real directory trees in `tmp_path`, including the hostile ones (a `..` out of the root, a
symlink out of the root, a cycle, a missing file).
"""

from __future__ import annotations

import logging
import os
import tempfile
import zipfile
from pathlib import Path

import pytest

import cbom_binary_scanner
from cbom_binary_scanner._internal.artifact_config.apache_config import parse_apache_config
from cbom_binary_scanner._internal.artifact_config.haproxy_config import parse_haproxy_config
from cbom_binary_scanner._internal.artifact_config.include_resolver import (
    IncludeContext,
    context_for,
)
from cbom_binary_scanner._internal.artifact_config.nginx_config import parse_nginx_config
from cbom_binary_scanner._internal.artifact_config.scanner import find_artifact_config
from cbom_binary_scanner._internal.artifact_config.ssh_config import (
    algorithms_of,
    parse_ssh_config,
    weaknesses_of,
)
from cbom_binary_scanner._internal.artifact_config.tls_policy import (
    CipherList,
    curve_name,
    dh_weakness,
    keyword_weakness,
    normalize_tls_version,
    parse_cipher_list,
    protocol_weakness,
    read_dh_param_bits,
    suite_weakness,
)
from cbom_binary_scanner._internal.evidence import (
    CoverageFlag,
    ProtocolConfig,
    SpecificAlgorithm,
)
from cbom_binary_scanner._internal.x1.network_policy_generated import (
    IANA_SSH_NAMES,
    MOZILLA_MIN_DH_BITS,
    MOZILLA_TLS_VERSIONS,
    SSH_ALGORITHMS,
)
from tests._internal.artifact_config._server_helpers import (
    SERVER,
    tls_by_version,
    weaknesses,
)

Finding = ProtocolConfig | SpecificAlgorithm


def _protocols(findings: tuple[Finding, ...]) -> list[ProtocolConfig]:
    return [f for f in findings if isinstance(f, ProtocolConfig)]


def _names(findings: tuple[Finding, ...]) -> set[str]:
    return {f.name for f in findings if isinstance(f, SpecificAlgorithm)}


def _write(path: Path, text: str | bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode() if isinstance(text, str) else text)
    return path


# ------------------------------------------------------------------------------------ nginx


def _benchmark_nginx() -> tuple[Finding, ...]:
    conf = SERVER / "nginx" / "nginx.conf"
    result = parse_nginx_config(conf.read_text(), IncludeContext(SERVER, conf.parent))
    assert result.problems == () and not result.limit_hit
    return result.findings


def test_benchmark_nginx_three_protocols_with_the_prohibited_ones_flagged() -> None:
    by_version = tls_by_version(_benchmark_nginx())
    assert {"1.0", "1.1", "1.2", "1.3"} <= set(by_version)
    assert "RFC 8996" in by_version["1.0"].weaknesses[0]
    assert "RFC 8996" in by_version["1.1"].weaknesses[0]
    assert by_version["1.2"].weaknesses == () and by_version["1.3"].weaknesses == ()


def test_benchmark_nginx_broken_suites_are_named_with_their_reason() -> None:
    found = weaknesses(_benchmark_nginx())
    rc4 = next(w for w in found if w.startswith("cipher:RC4-MD5"))
    assert "RC4" in rc4 and "MD5" in rc4 and "ssh-audit FAIL_RC4" in rc4
    des3 = next(w for w in found if w.startswith("cipher:DES-CBC3-SHA"))
    assert "3DES" in des3
    assert not any("ECDHE-RSA-AES128-GCM-SHA256" in w for w in found)  # a good suite is not flagged


def test_benchmark_nginx_exclusions_are_disabled_not_enabled() -> None:
    """`HIGH:!aNULL:!MD5` turns MD5 and aNULL *off*; reading `!MD5` as "MD5 is configured"
    would report the opposite of the file."""
    policy = next(p for p in _protocols(_benchmark_nginx()) if "RC4-MD5" in p.cipher_suites)
    assert policy.disabled_features == ("aNULL", "MD5")
    assert "MD5" not in policy.cipher_suites and "!MD5" not in policy.cipher_suites
    assert policy.cipher_suites == ("RC4-MD5", "DES-CBC3-SHA", "ECDHE-RSA-AES128-GCM-SHA256")


def test_benchmark_nginx_curve_and_weak_dh_from_the_dhparam_file() -> None:
    findings = _benchmark_nginx()
    assert "secp256r1" in _names(findings)  # prime256v1
    assert any(w.startswith("dh-params:1024 bits") for w in weaknesses(findings))


def test_the_included_strong_server_is_not_flagged() -> None:
    """`conf.d/strong.conf` is spliced into `http`; its server has its own protocols, suites and
    a 2048-bit dhparam, and none of the first server's weaknesses leak into it."""
    findings = _benchmark_nginx()
    strong = next(
        p for p in _protocols(findings) if "ECDHE-ECDSA-AES256-GCM-SHA384" in p.cipher_suites
    )
    assert strong.weaknesses == ()
    assert {"X25519", "secp384r1"} <= _names(findings)
    assert MOZILLA_MIN_DH_BITS == 2048


def test_nginx_tokenizer_handles_quotes_blocks_and_comments() -> None:
    text = """
    http { # a comment with ssl_protocols TLSv1 in it
      server
      {
        ssl_protocols TLSv1.2;  ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA';
        ssl_ecdh_curve secp521r1;
      }
    }
    """
    findings = parse_nginx_config(text).findings
    assert [p.version for p in _protocols(findings) if p.version] == ["1.2"]
    assert any(w.startswith("cipher:RC4-SHA") for w in weaknesses(findings))
    assert "secp521r1" in _names(findings)


def test_nginx_directives_at_top_level_without_a_server_block_are_one_group() -> None:
    findings = parse_nginx_config("ssl_protocols SSLv3 TLSv1.2;\n").findings
    versions = {p.version: p for p in _protocols(findings)}
    assert set(versions) == {"SSLv3", "1.2"}
    assert "RFC 7568" in versions["SSLv3"].weaknesses[0]


def test_an_absent_ssl_protocols_directive_claims_no_protocol() -> None:
    findings = parse_nginx_config("server { ssl_ciphers AES128-SHA; }").findings
    assert all(p.version is None for p in _protocols(findings))


def test_nginx_ssl_conf_command_carries_tls13_suites_and_groups() -> None:
    text = (
        "server { ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256; "
        "ssl_conf_command Groups X25519:secp384r1; }"
    )
    findings = parse_nginx_config(text).findings
    assert "TLS_AES_128_GCM_SHA256" in next(p for p in _protocols(findings)).cipher_suites
    assert {"X25519", "secp384r1"} <= _names(findings)


@pytest.mark.parametrize(
    "hostile",
    [
        "",
        "{",
        "}}}}",
        "server {" * 500,
        "ssl_ciphers '" + "A" * 100_000,
        "ssl_protocols " + "TLSv1 " * 50_000 + ";",
        "\x00\x01\x02 server { ssl_protocols",
        "http { " * 200 + "ssl_protocols TLSv1;" + " }" * 200,
    ],
    ids=lambda value: f"{len(value)}chars-{value[:6]!r}",
)
def test_nginx_never_raises_on_hostile_input(hostile: str) -> None:
    result = parse_nginx_config(hostile)
    assert isinstance(result.findings, tuple)


# ------------------------------------------------------------------------------------ Apache


def test_apache_vhosts_inherit_the_global_policy_and_override_it() -> None:
    conf = SERVER / "apache" / "ssl.conf"
    result = parse_apache_config(conf.read_text(), IncludeContext(SERVER, conf.parent))
    findings = result.findings
    by_version = tls_by_version(findings)
    # `SSLProtocol all -SSLv3` for the legacy vhost: TLS 1.0 and 1.1 are on, and flagged.
    assert "RFC 8996" in by_version["1.0"].weaknesses[0]
    assert "SSLv3" not in by_version
    # The strong vhost says `-all +TLSv1.2 +TLSv1.3` and replaces the global suites.
    strong = next(
        p for p in _protocols(findings) if "ECDHE-ECDSA-AES256-GCM-SHA384" in p.cipher_suites
    )
    assert not any("RC4" in w for w in strong.weaknesses)
    # The legacy vhost inherits RC4-SHA and the 1024-bit dhparam.
    legacy = [w for w in weaknesses(findings) if w.startswith("cipher:RC4-SHA")]
    assert legacy and any(w.startswith("dh-params:1024") for w in weaknesses(findings))
    assert {"X25519", "secp256r1"} <= _names(findings)


@pytest.mark.parametrize(
    ("directive", "expected"),
    [
        ("all", {"SSLv3", "1.0", "1.1", "1.2", "1.3"}),
        ("all -SSLv3", {"1.0", "1.1", "1.2", "1.3"}),
        ("all -SSLv3 -TLSv1 -TLSv1.1", {"1.2", "1.3"}),
        ("TLSv1", {"1.0"}),  # a bare name is an exact set
        ("TLSv1.2 TLSv1.3", {"1.2", "1.3"}),
        ("-all +TLSv1.2", {"1.2"}),
        ("+TLSv1.2 +TLSv1.3", {"1.2", "1.3"}),
        ("all -all +TLSv1.3", {"1.3"}),
    ],
)
def test_apache_ssl_protocol_semantics(directive: str, expected: set[str]) -> None:
    findings = parse_apache_config(f"SSLProtocol {directive}\n").findings
    assert {p.version for p in _protocols(findings) if p.version} == expected


def test_apache_line_continuation_comments_and_section_case() -> None:
    text = """
    # SSLProtocol TLSv1 -- a comment
    <ifmodule MOD_SSL.C>
      SSLCipherSuite ECDHE-RSA-AES128-GCM-SHA256:\\
                     RC4-MD5
    </ifmodule>
    """
    findings = parse_apache_config(text).findings
    assert any(w.startswith("cipher:RC4-MD5") for w in weaknesses(findings))
    assert tls_by_version(findings) == {}  # the commented-out SSLProtocol did not count


def test_apache_protocol_qualified_cipher_suite() -> None:
    text = "SSLCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384\nSSLCipherSuite RC4-SHA\n"
    findings = parse_apache_config(text).findings
    assert any(w.startswith("cipher:RC4-SHA") for w in weaknesses(findings))


@pytest.mark.parametrize(
    "hostile",
    ["<", "<VirtualHost", "</VirtualHost>" * 10, "SSLProtocol", "<a>" * 300, "\\\n" * 1000],
    ids=lambda value: f"{len(value)}chars-{value[:6]!r}",
)
def test_apache_never_raises_on_hostile_input(hostile: str) -> None:
    assert isinstance(parse_apache_config(hostile).findings, tuple)


# ----------------------------------------------------------------------------------- HAProxy


def test_haproxy_bind_inherits_defaults_and_overrides_them() -> None:
    conf = SERVER / "haproxy" / "haproxy.cfg"
    result = parse_haproxy_config(conf.read_text(), IncludeContext(SERVER, conf.parent))
    findings = result.findings
    by_version = tls_by_version(findings)
    # The legacy bind inherits `ssl-min-ver TLSv1.0`: 1.0 and 1.1 are on, and flagged.
    assert "RFC 8996" in by_version["1.0"].weaknesses[0]
    assert "RFC 8996" in by_version["1.1"].weaknesses[0]
    # `no-sslv3` states what is off; it is recorded, and SSLv3 is not "enabled".
    assert "SSLv3" not in by_version
    assert any("SSLv3" in p.disabled_features for p in _protocols(findings))
    # The default ciphers carry RC4-MD5; the https bind overrides them with its own list.
    assert any(w.startswith("cipher:RC4-MD5") for w in weaknesses(findings))
    https_policy = next(
        p
        for p in _protocols(findings)
        if "TLS_AES_128_GCM_SHA256" in p.cipher_suites and "RC4-MD5" not in p.cipher_suites
    )
    assert "aNULL" in https_policy.disabled_features
    assert {"X25519", "secp384r1"} <= _names(findings)


def test_haproxy_only_a_ssl_bind_terminates_tls() -> None:
    text = "frontend f\n    bind *:80\n    bind *:443 ssl crt x.pem ssl-min-ver TLSv1.2\n"
    findings = parse_haproxy_config(text).findings
    assert {p.version for p in _protocols(findings)} == {"1.2", "1.3"}


def test_haproxy_force_and_default_dh_param() -> None:
    text = (
        "global\n    tune.ssl.default-dh-param 1024\n"
        "frontend f\n    bind *:443 ssl crt x.pem force-tlsv12\n"
    )
    findings = parse_haproxy_config(text).findings
    assert {p.version for p in _protocols(findings) if p.version} == {"1.2"}
    assert any(w.startswith("dh-params:1024") for w in weaknesses(findings))


def test_haproxy_a_bare_no_flag_does_not_enable_the_other_versions() -> None:
    text = "frontend f\n    bind *:443 ssl crt x.pem no-tlsv10\n"
    findings = parse_haproxy_config(text).findings
    assert [p for p in _protocols(findings) if p.version] == []
    assert any("TLSv1.0" in p.disabled_features for p in _protocols(findings))


@pytest.mark.parametrize(
    "hostile",
    ["bind", "frontend\nbind ssl ssl ssl", "\x00" * 100, "#" * 100_000],
    ids=lambda value: f"{len(value)}chars-{value[:6]!r}",
)
def test_haproxy_never_raises_on_hostile_input(hostile: str) -> None:
    assert isinstance(parse_haproxy_config(hostile).findings, tuple)


# ------------------------------------------------------------------------------------- SSH


def test_benchmark_sshd_flags_ssh_rsa_and_group1() -> None:
    conf = SERVER / "ssh" / "sshd_config"
    result = parse_ssh_config(conf.read_text())
    flags = weaknesses(result.findings)
    assert any(w.startswith("ssh-key:ssh-rsa") and "SHA-1" in w for w in flags)
    kex = next(w for w in flags if w.startswith("ssh-kex:diffie-hellman-group1-sha1"))
    assert "1024-bit" in kex and "SHOULD NOT" in kex and "RFC 9142" in kex
    assert any(w.startswith("ssh-enc:3des-cbc") for w in flags)
    assert any(w.startswith("ssh-mac:hmac-md5") for w in flags)
    assert any(w.startswith("ssh-mac:hmac-sha1-96") for w in flags)
    assert not any("curve25519" in w or "chacha20" in w or "ssh-ed25519" in w for w in flags)
    # Disabled is disabled: `-ssh-dss` is recorded, never reported as in use.
    protocol = next(p for p in _protocols(result.findings))
    assert protocol.disabled_features == ("ssh-dss",)
    assert "ssh-dss" not in protocol.cipher_suites


def test_sshd_decomposes_names_into_algorithms() -> None:
    names = _names(parse_ssh_config((SERVER / "ssh" / "sshd_config").read_text()).findings)
    assert {
        "X25519",
        "DH",
        "RSA",
        "Ed25519",
        "AES-256-GCM",
        "3DES-EDE-CBC",
        "HMAC-SHA-256",
    } <= names


def test_ssh_client_list_prefixes_and_wildcards() -> None:
    result = parse_ssh_config((SERVER / "ssh" / "ssh_config").read_text())
    protocol = next(iter(_protocols(result.findings)))
    # `+x` is enabled in addition to a default the file does not state ...
    assert "diffie-hellman-group1-sha1" in protocol.cipher_suites
    # ... `-x` is disabled, and `3des*` expanded against the names the registries know.
    assert "aes128-cbc" in protocol.disabled_features
    assert "3des-cbc" in protocol.disabled_features
    assert not any("3des" in w for w in protocol.weaknesses)  # removed, so not flagged


def test_ssh_protocol_one_is_flagged_with_its_source() -> None:
    result = parse_ssh_config("Protocol 2,1\n")
    assert any("OpenSSH 7.5 release notes" in w for w in weaknesses(result.findings))
    assert not weaknesses(parse_ssh_config("Protocol 2\n").findings)


def test_ssh_config_with_equals_quotes_and_case() -> None:
    result = parse_ssh_config('ciphers = "3des-cbc,aes128-ctr"\nMACS hmac-md5\n')
    assert any(w.startswith("ssh-enc:3des-cbc") for w in weaknesses(result.findings))
    assert any(w.startswith("ssh-mac:hmac-md5") for w in weaknesses(result.findings))


def test_ssh_sniff_requires_more_than_one_matching_line() -> None:
    lonely = b"Ciphers are discussed in this essay\nCiphers aes128-ctr\n"
    assert find_artifact_config(lonely, "notes.txt").findings == ()
    configured = b"Port 22\nPermitRootLogin no\nCiphers 3des-cbc\n"
    assert find_artifact_config(configured, "anything").source == "ssh_config"
    assert find_artifact_config(b"Ciphers 3des-cbc\n", "sshd_config").source == "ssh_config"


def test_the_ssh_vocabulary_is_registered_somewhere() -> None:
    """A name this module maps that neither IANA nor ssh-audit knows is a typo."""
    for section in ("kex", "key", "enc", "mac"):
        known = set(SSH_ALGORITHMS[section]) | set(IANA_SSH_NAMES[section])
        for name in (
            "curve25519-sha256",
            "diffie-hellman-group1-sha1",
            "diffie-hellman-group14-sha256",
            "ecdh-sha2-nistp256",
            "ssh-rsa",
            "ssh-ed25519",
            "rsa-sha2-256",
            "aes128-ctr",
            "aes256-gcm@openssh.com",
            "chacha20-poly1305@openssh.com",
            "3des-cbc",
            "hmac-sha2-256",
            "hmac-md5",
            "arcfour",
        ):
            if algorithms_of(section, name) or weaknesses_of(section, name):
                assert name in known, (section, name)


def test_algorithms_of_never_raises_and_stays_in_its_vocabulary() -> None:
    for section in ("kex", "key", "enc", "mac"):
        for name in sorted(set(SSH_ALGORITHMS[section]) | set(IANA_SSH_NAMES[section])):
            for algorithm in algorithms_of(section, name):
                assert algorithm and len(algorithm) < 40, (section, name, algorithm)


# --------------------------------------------------------------------------- the policy itself


def test_prohibited_protocols_are_permitted_at_no_mozilla_level() -> None:
    """Two independent sources for the same set: the IETF prohibitions the scanner cites, and
    the TLS versions Mozilla's guidelines permit at any level."""
    permitted = {
        normalize_tls_version(v) for versions in MOZILLA_TLS_VERSIONS.values() for v in versions
    }
    for version in ("SSLv2", "SSLv3", "1.0", "1.1"):
        assert protocol_weakness(version) is not None
        assert version not in permitted
    for allowed in permitted:
        assert allowed is not None and protocol_weakness(allowed) is None


def test_cipher_list_parsing_polarity_keywords_and_options() -> None:
    parsed = parse_cipher_list(
        "RC4-MD5:+AES128-SHA:!DES:-NULL:HIGH:ECDHE+AESGCM:@STRENGTH:@SECLEVEL=1:BOGUS"
    )
    assert parsed == CipherList(
        explicit=("RC4-MD5", "AES128-SHA"),
        unrecognized=("BOGUS",),
        excluded=("DES", "NULL"),
        keywords=("HIGH", "ECDHE+AESGCM"),
        options=("@STRENGTH", "@SECLEVEL=1"),
    )
    assert parse_cipher_list("").explicit == ()
    assert parse_cipher_list(":::!:-:+").explicit == ()


def test_keyword_and_suite_weakness_are_derived_from_the_table() -> None:
    assert "RC4" in (keyword_weakness("RC4") or "")
    assert keyword_weakness("HIGH") is None  # a group this module does not call weak
    assert keyword_weakness("EXPORT") is not None
    assert suite_weakness("ECDHE-RSA-AES256-GCM-SHA384") is None
    assert "plaintext" in (suite_weakness("NULL-SHA") or "") or "no encryption" in (
        suite_weakness("NULL-SHA") or ""
    )
    assert suite_weakness("not-a-suite") is None


def test_dh_weakness_threshold_is_mozillas() -> None:
    assert dh_weakness(1024) and f"{MOZILLA_MIN_DH_BITS}-bit" in (dh_weakness(1024) or "")
    assert dh_weakness(MOZILLA_MIN_DH_BITS) is None
    assert dh_weakness(4096) is None
    assert dh_weakness(0) is None


def test_curve_names_are_normalised() -> None:
    assert curve_name("prime256v1") == curve_name("secp256r1") == curve_name("P-256") == "secp256r1"
    assert curve_name("auto") is None and curve_name("") is None and curve_name("ffdhe2048") is None


def test_dh_parameter_files_are_read_for_their_prime_size() -> None:
    assert read_dh_param_bits((SERVER / "dh" / "dhparam1024.pem").read_bytes()) == 1024
    assert read_dh_param_bits((SERVER / "dh" / "dhparam2048.pem").read_bytes()) == 2048
    assert (
        read_dh_param_bits(b"-----BEGIN DH PARAMETERS-----\n!!!\n-----END DH PARAMETERS-----")
        is None
    )
    assert read_dh_param_bits(b"") is None
    truncated = (SERVER / "dh" / "dhparam1024.pem").read_bytes()[
        :60
    ] + b"\n-----END DH PARAMETERS-----\n"
    assert read_dh_param_bits(truncated) is None


# ------------------------------------------------------------------------------ includes


def _tree(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "root"
    _write(
        root / "etc/nginx/nginx.conf",
        "http {\n  include /etc/nginx/conf.d/*.conf;\n  include snippets/tls.conf;\n}\n",
    )
    _write(
        root / "etc/nginx/conf.d/a.conf",
        "server { ssl_protocols TLSv1; ssl_ciphers RC4-SHA; }\n",
    )
    _write(root / "etc/nginx/snippets/tls.conf", "ssl_ecdh_curve secp384r1;\n")
    return root, root / "etc/nginx/nginx.conf"


def test_absolute_includes_map_under_the_scan_root_and_relative_ones_under_the_file(
    tmp_path: Path,
) -> None:
    root, conf = _tree(tmp_path)
    result = parse_nginx_config(conf.read_text(), IncludeContext(root, conf.parent))
    assert result.problems == ()
    assert any(p.version == "1.0" for p in _protocols(result.findings))
    assert any(w.startswith("cipher:RC4-SHA") for w in weaknesses(result.findings))


def test_a_dotdot_include_out_of_the_root_is_refused_and_flagged(tmp_path: Path) -> None:
    root, conf = _tree(tmp_path)
    _write(tmp_path / "secret.conf", "ssl_protocols SSLv3;\n")
    conf.write_text("http { include ../../../secret.conf; ssl_protocols TLSv1.3; }\n")
    result = parse_nginx_config(conf.read_text(), IncludeContext(root, conf.parent))
    assert any("outside the scan root refused" in p for p in result.problems)
    assert "SSLv3" not in {p.version for p in _protocols(result.findings)}  # never read


def test_a_symlink_out_of_the_root_is_refused(tmp_path: Path) -> None:
    root, conf = _tree(tmp_path)
    outside = _write(tmp_path / "outside.conf", "ssl_protocols SSLv3;\n")
    link = root / "etc/nginx/conf.d/link.conf"
    try:
        os.symlink(outside, link)
    except (OSError, NotImplementedError):
        pytest.skip("this platform will not create symlinks here")
    result = parse_nginx_config(conf.read_text(), IncludeContext(root, conf.parent))
    assert any("outside the scan root refused" in p for p in result.problems)
    assert "SSLv3" not in {p.version for p in _protocols(result.findings)}


def test_an_include_cycle_is_cut_not_followed(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _write(root / "n/a.conf", "include b.conf;\nssl_protocols TLSv1.2;\n")
    _write(root / "n/b.conf", "include a.conf;\n")
    ctx = IncludeContext(root, root / "n")
    result = parse_nginx_config((root / "n/a.conf").read_text(), ctx)
    assert any(p.version == "1.2" for p in _protocols(result.findings))
    # a.conf is the entry point (not "entered"), b includes a once, which includes b: cut there.
    assert result.problems == () or any("cycle" in p for p in result.problems)


def test_a_missing_include_is_a_coverage_gap_not_silence(tmp_path: Path) -> None:
    root = tmp_path / "r"
    conf = _write(
        root / "etc/nginx/nginx.conf",
        "http { include /etc/nginx/missing/*.conf; include nope.conf; ssl_protocols TLSv1.2; }\n",
    )
    result = find_artifact_config(
        conf.read_bytes(), "nginx.conf", IncludeContext(root, conf.parent)
    )
    assert result.source == "nginx_config"
    assert CoverageFlag.CONFIG_INCLUDE_UNRESOLVED in result.coverage
    assert any(isinstance(f, ProtocolConfig) and f.version == "1.2" for f in result.findings)


def test_include_limits_are_enforced(tmp_path: Path) -> None:
    root = tmp_path / "r"
    for i in range(200):
        _write(root / f"n/c{i:03}.conf", f"# {i}\n")
    _write(root / "n/main.conf", "include c*.conf;\nssl_protocols TLSv1.2;\n")
    ctx = IncludeContext(root, root / "n")
    result = parse_nginx_config((root / "n/main.conf").read_text(), ctx)
    assert any("limit" in p for p in result.problems)

    deep = tmp_path / "deep"
    for i in range(12):
        _write(deep / f"d/{i}.conf", f"include {i + 1}.conf;\n")
    _write(deep / "d/12.conf", "ssl_protocols TLSv1;\n")
    result = parse_nginx_config("include 0.conf;\n", IncludeContext(deep, deep / "d"))
    assert result.limit_hit  # beyond the depth bound: stopped, and said so


def test_an_oversized_include_is_not_read(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _write(root / "n/big.conf", b"# " + b"x" * (2 << 20) + b"\nssl_protocols SSLv3;\n")
    conf = _write(root / "n/main.conf", "include big.conf;\n")
    result = parse_nginx_config(conf.read_text(), IncludeContext(root, conf.parent))
    assert any("too large" in p for p in result.problems)
    assert result.findings == ()


def test_apache_and_ssh_includes(tmp_path: Path) -> None:
    root = tmp_path / "r"
    _write(root / "etc/httpd/conf.d/ssl.conf", "SSLProtocol TLSv1\n")
    apache = _write(
        root / "etc/httpd/conf/httpd.conf", "IncludeOptional /etc/httpd/conf.d/*.conf\n"
    )
    result = parse_apache_config(apache.read_text(), IncludeContext(root, apache.parent))
    assert {p.version for p in _protocols(result.findings) if p.version} == {"1.0"}

    _write(root / "etc/ssh/sshd_config.d/10.conf", "Ciphers 3des-cbc\n")
    sshd = _write(root / "etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n")
    ssh = parse_ssh_config(sshd.read_text(), IncludeContext(root, sshd.parent))
    assert any(w.startswith("ssh-enc:3des-cbc") for w in weaknesses(ssh.findings))


def test_hostile_include_patterns_do_not_raise(tmp_path: Path) -> None:
    ctx = IncludeContext(tmp_path, tmp_path)
    for pattern in (
        "",
        "\x00",
        "a" * 5000,
        "[",
        "***",
        "/",
        "..",
        "../" * 40,
        "C:\\Windows\\win.ini",
    ):
        assert ctx.expand(pattern) == []


def test_context_for_peels_the_member_path_off_the_local_path(tmp_path: Path) -> None:
    layer = tmp_path / "layer"
    conf = _write(layer / "etc/nginx/nginx.conf", "x")
    context = context_for(conf, "etc/nginx/nginx.conf")
    assert context is not None
    assert context.root == layer.resolve() and context.base == conf.parent.resolve()
    lone = _write(tmp_path / "lone.conf", "x")
    alone = context_for(lone, "lone.conf")
    assert alone is not None and alone.root == tmp_path.resolve()
    assert context_for(lone, "") is None


# ---------------------------------------------------------------------------- the whole scan


def test_an_image_layer_is_scanned_end_to_end_into_a_cbom(tmp_path: Path) -> None:
    """A zip standing for a container layer: the included file and the dhparam file are found
    inside it, every suite is decomposed into algorithms, and the weaknesses reach the CBOM."""
    layer = tmp_path / "layer.zip"
    with zipfile.ZipFile(layer, "w") as zf:
        zf.write(SERVER / "nginx" / "nginx.conf", "etc/nginx/nginx.conf")
        zf.write(SERVER / "nginx" / "conf.d" / "strong.conf", "etc/nginx/conf.d/strong.conf")
        zf.write(SERVER / "dh" / "dhparam1024.pem", "etc/dh/dhparam1024.pem")
        zf.write(SERVER / "dh" / "dhparam2048.pem", "etc/dh/dhparam2048.pem")
        zf.write(SERVER / "ssh" / "sshd_config", "etc/ssh/sshd_config")
    result = cbom_binary_scanner.scan(
        layer, logger=logging.getLogger("t"), temp_dir_factory=tempfile.TemporaryDirectory
    )
    algorithms = {
        e.hypothesis.name for e in result.evidence if isinstance(e.hypothesis, SpecificAlgorithm)
    }
    assert {"RC4-128", "3DES-EDE-CBC", "MD5", "AES-128-GCM", "secp256r1"} <= algorithms

    output = cbom_binary_scanner.emit_cbom(result)
    from tests._internal.cbom._schema_validation import assert_valid_cyclonedx

    assert_valid_cyclonedx(output.cyclonedx_1_6, "1.6")
    assert_valid_cyclonedx(output.cyclonedx_1_7, "1.7")
    for document in (output.cyclonedx_1_6, output.cyclonedx_1_7):
        flagged = [
            p["value"]
            for c in document["components"]  # type: ignore[attr-defined]
            for p in c.get("properties", [])
            if p["name"] == "cbom:protocol_weaknesses"
        ]
        text = " ".join(flagged)
        assert "TLSv1.0" in text and "RC4-MD5" in text and "ssh-rsa" in text
        assert "diffie-hellman-group1-sha1" in text
    types = {
        c["cryptoProperties"]["protocolProperties"]["type"]
        for c in output.cyclonedx_1_7["components"]  # type: ignore[attr-defined]
        if c.get("type") == "cryptographic-asset"
        and "protocolProperties" in c.get("cryptoProperties", {})
    }
    assert types == {"tls", "ssh"}
    # The included file and the dhparam files resolved inside the layer: no include gap.
    assert CoverageFlag.CONFIG_INCLUDE_UNRESOLVED not in {c.flag for c in result.coverage}


def test_the_older_formats_still_win_when_they_should() -> None:
    """The server sniffs run first, so an OpenSSL config keeps being an OpenSSL config."""
    openssl = (
        Path(__file__).parent.parent.parent
        / "fixtures"
        / "artifact_config"
        / "openssl_ssl_sect_excerpt.cnf"
    ).read_bytes()
    assert find_artifact_config(openssl, "openssl.cnf").source == "openssl_config"
    plain = b"This file is prose that mentions ssl_protocols and SSLProtocol in a sentence.\n"
    assert find_artifact_config(plain, "readme.txt").findings == ()
