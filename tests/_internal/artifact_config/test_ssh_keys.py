"""OpenSSH key files and Match/Host scope (dossier 0014). Keys are generated here."""

from __future__ import annotations

import base64
import struct
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa

from cbom_binary_scanner._internal.artifact_config import ssh_keys
from cbom_binary_scanner._internal.artifact_config.scanner import find_artifact_config
from cbom_binary_scanner._internal.artifact_config.ssh_config import parse_ssh_config
from cbom_binary_scanner._internal.evidence import (
    ProtocolConfig,
    RelatedCryptoMaterial,
    SpecificAlgorithm,
)

_VENDOR = Path(__file__).resolve().parents[3] / "vendor" / "openssh-key-format"


def _vendored(name: str) -> bytes:
    latest = max(p for p in _VENDOR.iterdir() if p.is_dir())
    return (latest / name).read_bytes()


def _pub(key: object) -> bytes:
    return key.public_key().public_bytes(ser.Encoding.OpenSSH, ser.PublicFormat.OpenSSH)  # type: ignore[attr-defined,no-any-return]


def _split(
    findings: tuple[object, ...],
) -> tuple[ProtocolConfig, list[RelatedCryptoMaterial], list[str]]:
    config = next(f for f in findings if isinstance(f, ProtocolConfig))
    materials = [f for f in findings if isinstance(f, RelatedCryptoMaterial)]
    names = [f.name for f in findings if isinstance(f, SpecificAlgorithm)]
    return config, materials, names


def test_format_literals_are_openssh_own() -> None:
    sshkey_c = _vendored("sshkey.c")
    protocol = _vendored("PROTOCOL.key")
    assert b'"' + ssh_keys.MARK_BEGIN + rb'\n"' in sshkey_c
    assert b'"' + ssh_keys.MARK_END + rb'\n"' in sshkey_c
    assert b'AUTH_MAGIC\t\t"' + ssh_keys.AUTH_MAGIC.rstrip(b"\x00") + b'"' in sshkey_c
    assert f'KDFNAME\t\t\t"{ssh_keys.KDF_BCRYPT}"'.encode() in sshkey_c
    assert f'cipher "{ssh_keys.NONE}" and the KDF "{ssh_keys.NONE}"'.encode() in protocol


def test_authorized_keys_and_known_hosts_lines() -> None:
    r = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    e = ec.generate_private_key(ec.SECP384R1())
    d = dsa.generate_private_key(key_size=1024)  # noqa: S505 -- the weak key under test
    data = (
        b'from="10.0.0.0/8",no-pty ' + _pub(r) + b" ops@host\n"
        b"@cert-authority *.example.com " + _pub(e) + b"\n"
        b"|1|abc=|def= " + _pub(d) + b"\n"
        b"# ssh-rsa notbase64\n"
    )
    config, materials, names = _split(ssh_keys.find_ssh_keys(data))
    assert [m.size_bits for m in materials] == [3072, 384, 1024]
    assert {m.material_type for m in materials} == {"public-key"}
    assert names == ["RSA", "ECDSA", "secp384r1", "DSA"]
    assert "SHA-1" not in names
    assert any(w.startswith("ssh-key:ssh-dss") for w in config.weaknesses)
    assert not any("ssh-rsa" in w for w in config.weaknesses)


def test_blob_type_must_match_the_token() -> None:
    line = _pub(ed25519.Ed25519PrivateKey.generate()).replace(b"ssh-ed25519", b"ssh-rsa")
    assert ssh_keys.find_ssh_keys(line) == ()


def test_unencrypted_openssh_private_key() -> None:
    key = ed25519.Ed25519PrivateKey.generate()
    pem = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption())
    config, materials, names = _split(ssh_keys.find_ssh_keys(pem))
    assert "openssh-key-v1:none/none" in config.cipher_suites
    assert any("unencrypted" in w for w in config.weaknesses)
    assert materials == [RelatedCryptoMaterial("private-key", 256, "OpenSSH")]
    assert names == ["Ed25519"]


def _s(value: bytes) -> bytes:
    return struct.pack(">I", len(value)) + value


def _reheader(pem: bytes, cipher: bytes, kdf: bytes, kdf_options: bytes) -> bytes:
    """An openssh-key-v1 container with its plaintext header (PROTOCOL.key section 1)
    rewritten; the body is never decrypted, so this needs no passphrase or bcrypt module."""
    body = pem.split(ssh_keys.MARK_BEGIN)[1].split(ssh_keys.MARK_END)[0]
    raw = base64.b64decode(b"".join(body.split()))
    pos = len(ssh_keys.AUTH_MAGIC)
    for _ in range(3):
        (length,) = struct.unpack_from(">I", raw, pos)
        pos += 4 + length
    raw = ssh_keys.AUTH_MAGIC + _s(cipher) + _s(kdf) + _s(kdf_options) + raw[pos:]
    return ssh_keys.MARK_BEGIN + b"\n" + base64.encodebytes(raw) + ssh_keys.MARK_END + b"\n"


def test_encrypted_openssh_private_key_reports_cipher_and_kdf() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    plain = key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption())
    pem = _reheader(
        plain, b"aes256-ctr", b"bcrypt", _s(b"0123456789abcdef") + struct.pack(">I", 16)
    )
    result = find_artifact_config(pem, "id_rsa")
    assert result.source == "ssh_key"
    config, materials, names = _split(result.findings)
    assert "openssh-key-v1:aes256-ctr/bcrypt/rounds=16" in config.cipher_suites
    assert not any("unencrypted" in w for w in config.weaknesses)
    assert materials[0].size_bits == 2048
    assert "RSA" in names and "AES-256-CTR" in names


def test_weak_private_key_cipher_is_flagged() -> None:
    plain = ed25519.Ed25519PrivateKey.generate().private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.OpenSSH, ser.NoEncryption()
    )
    pem = _reheader(plain, b"3des-cbc", b"bcrypt", _s(b"salt") + struct.pack(">I", 16))
    config, _materials, _names = _split(ssh_keys.find_ssh_keys(pem))
    assert any(w.startswith("ssh-enc:3des-cbc") for w in config.weaknesses)


def test_pem_dsa_and_ec_keys_carry_their_algorithm() -> None:
    d = dsa.generate_private_key(key_size=2048).private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption()
    )
    assert b"BEGIN DSA PRIVATE KEY" in d
    found = find_artifact_config(d, "k.pem").findings
    assert SpecificAlgorithm(name="DSA") in found
    e = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption()
    )
    assert SpecificAlgorithm(name="secp256r1") in find_artifact_config(e, "k.pem").findings


def test_known_hosts_file_is_dispatched() -> None:
    data = b"host.example.com " + _pub(ed25519.Ed25519PrivateKey.generate()) + b"\n"
    assert find_artifact_config(data, "known_hosts").source == "ssh_key"


def _weak(text: str) -> tuple[str, ...]:
    for f in parse_ssh_config(text).findings:
        if isinstance(f, ProtocolConfig):
            return f.weaknesses
    return ()


def test_match_block_scopes_its_weakness() -> None:
    weak = _weak("Ciphers aes256-ctr\nMatch User legacy\n  Ciphers 3des-cbc\n")
    assert len(weak) == 1 and weak[0].endswith("[Match User legacy]")


def test_host_star_and_match_all_are_global() -> None:
    weak = _weak("Host *\n  Ciphers 3des-cbc\n")
    assert weak and not weak[0].endswith("]")
    weak = _weak("Host old\n Ciphers aes128-ctr\nMatch all\n Ciphers 3des-cbc\n")
    assert weak and not weak[0].endswith("]")


def test_same_weakness_global_and_scoped_is_reported_both_ways() -> None:
    weak = _weak("Ciphers 3des-cbc\nHost legacy.example\n Ciphers 3des-cbc\nProtocol 1\n")
    assert len([w for w in weak if w.startswith("ssh-enc:3des-cbc")]) == 2
    assert any(w.startswith("ssh-protocol:1") and w.endswith("[Host legacy.example]") for w in weak)
