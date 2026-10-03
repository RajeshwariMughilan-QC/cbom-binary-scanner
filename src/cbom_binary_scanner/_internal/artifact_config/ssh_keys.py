"""OpenSSH key files (dossier 0014): public keys in `.pub`, `authorized_keys` and
`known_hosts`, and openssh-key-v1 private keys, with key type, size, and for a private key
its cipher and KDF.

Every format literal here is asserted by the tests to occur in the vendored
`openssh-key-format` snapshot (PROTOCOL.key, sshkey.c).
"""

from __future__ import annotations

import base64
import binascii
import re
import struct

from cbom_binary_scanner._internal.artifact_config.certificates import (
    _key_algorithm_and_size,
    cryptography_available,
)
from cbom_binary_scanner._internal.artifact_config.ssh_config import (
    _known_names,
    algorithms_of,
    weaknesses_of,
)
from cbom_binary_scanner._internal.evidence import (
    ProtocolConfig,
    RelatedCryptoMaterial,
    SpecificAlgorithm,
)

MARK_BEGIN = b"-----BEGIN OPENSSH PRIVATE KEY-----"
MARK_END = b"-----END OPENSSH PRIVATE KEY-----"
AUTH_MAGIC = b"openssh-key-v1\x00"
NONE = "none"  # PROTOCOL.key §5: the cipher and KDF of an unencrypted key
KDF_BCRYPT = "bcrypt"

_MAX_KEYS = 256
_HASHES = frozenset({"SHA-1", "SHA-256", "SHA-384", "SHA-512"})
_KEY_TYPES = frozenset(_known_names("key"))
_PUBLIC_RE = re.compile(
    rb"(?<![\w@.-])([a-z0-9][a-z0-9@.+-]{2,63})[ \t]+([A-Za-z0-9+/]{16,}={0,2})"
)


def _string(buf: bytes, pos: int) -> tuple[bytes, int]:
    if pos + 4 > len(buf):
        raise ValueError("truncated")
    (length,) = struct.unpack_from(">I", buf, pos)
    end = pos + 4 + length
    if end > len(buf):
        raise ValueError("truncated")
    return buf[pos + 4 : end], end


def _size_of(key_type: str, blob: bytes) -> int | None:
    if not cryptography_available():
        return None
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.serialization import load_ssh_public_key

    try:
        key = load_ssh_public_key(key_type.encode() + b" " + base64.b64encode(blob))
    except (ValueError, UnsupportedAlgorithm, TypeError):
        return None
    return _key_algorithm_and_size(key)[1]


def _key_algorithms(key_type: str) -> list[str]:
    return [a for a in algorithms_of("key", key_type) if a not in _HASHES]


def _key_weaknesses(key_type: str) -> list[str]:
    # ssh-rsa's verdict is about SHA-1 signatures, not the key (dossier 0014 rule 3).
    return [w for w in weaknesses_of("key", key_type) if "SHA-1" not in w and "SHA1" not in w]


class _Collector:
    def __init__(self) -> None:
        self.types: list[str] = []
        self.weak: list[str] = []
        self.algorithms: list[str] = []
        self.materials: list[RelatedCryptoMaterial] = []

    def key(self, key_type: str, blob: bytes, material_type: str) -> None:
        self.materials.append(
            RelatedCryptoMaterial(
                material_type=material_type, size_bits=_size_of(key_type, blob), format="OpenSSH"
            )
        )
        self.types.append(key_type)
        self.weak.extend(_key_weaknesses(key_type))
        self.algorithms.extend(_key_algorithms(key_type))

    def findings(self) -> tuple[ProtocolConfig | RelatedCryptoMaterial | SpecificAlgorithm, ...]:
        if not self.materials:
            return ()
        out: list[ProtocolConfig | RelatedCryptoMaterial | SpecificAlgorithm] = [
            ProtocolConfig(
                protocol_type="ssh",
                cipher_suites=tuple(dict.fromkeys(self.types)),
                weaknesses=tuple(dict.fromkeys(self.weak)),
            )
        ]
        out.extend(self.materials)
        out.extend(SpecificAlgorithm(name=a) for a in dict.fromkeys(self.algorithms))
        return tuple(out)


def _private_key(armoured: bytes, collector: _Collector) -> None:
    body = armoured.split(MARK_BEGIN, 1)[1].split(MARK_END, 1)[0]
    try:
        raw = base64.b64decode(b"".join(body.split()), validate=True)
    except (binascii.Error, ValueError):
        return
    if not raw.startswith(AUTH_MAGIC):
        return
    try:
        cipher_b, pos = _string(raw, len(AUTH_MAGIC))
        kdf_b, pos = _string(raw, pos)
        kdf_options, pos = _string(raw, pos)
        (count,) = struct.unpack_from(">I", raw, pos)
        pos += 4
        blobs = []
        for _ in range(min(count, _MAX_KEYS)):
            blob, pos = _string(raw, pos)
            blobs.append(blob)
    except (ValueError, struct.error):
        return
    cipher, kdf = cipher_b.decode("ascii", "replace"), kdf_b.decode("ascii", "replace")
    label = f"openssh-key-v1:{cipher}/{kdf}"
    if kdf == KDF_BCRYPT:
        try:
            _salt, opt_pos = _string(kdf_options, 0)
            (rounds,) = struct.unpack_from(">I", kdf_options, opt_pos)
            label += f"/rounds={rounds}"
        except (ValueError, struct.error):
            pass
    collector.types.append(label)
    if cipher == NONE:
        collector.weak.append(
            "ssh-private-key:unencrypted (OpenSSH PROTOCOL.key section 5: cipher none)"
        )
    else:
        collector.weak.extend(weaknesses_of("enc", cipher))
        collector.algorithms.extend(algorithms_of("enc", cipher))
    for blob in blobs:
        try:
            type_b, _ = _string(blob, 0)
        except ValueError:
            continue
        key_type = type_b.decode("ascii", "replace")
        if key_type in _KEY_TYPES:
            collector.key(key_type, blob, "private-key")


def find_ssh_keys(
    data: bytes,
) -> tuple[ProtocolConfig | RelatedCryptoMaterial | SpecificAlgorithm, ...]:
    """Findings for every OpenSSH key the file holds; empty when it holds none."""
    collector = _Collector()
    if MARK_BEGIN in data:
        _private_key(data, collector)
    for match in _PUBLIC_RE.finditer(data):
        key_type = match.group(1).decode("ascii")
        if key_type not in _KEY_TYPES:
            continue
        try:
            blob = base64.b64decode(match.group(2), validate=True)
            type_b, _ = _string(blob, 0)
        except (binascii.Error, ValueError):
            continue
        if type_b == match.group(1):
            collector.key(key_type, blob, "public-key")
        if len(collector.materials) >= _MAX_KEYS:
            break
    return collector.findings()
