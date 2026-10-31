"""Secret-removal boundary between untrusted collector agents and everything else.

Agents (Frida scripts, eBPF readers, CLR profiler) run with the target, so
their output is untrusted. Raw agent output must pass this module before it
becomes a `schema.DynamicEvent`.

Allowed: algorithm name, size, curve/group, mode, padding, provider, call
site, workload identity. Never: key bytes, plaintext, ciphertext, IV/nonce,
passwords, tokens, full certificates, raw memory. Enforced by field-name
denial and a length cap, not by trusting each collector.
"""

from __future__ import annotations

# Field names that must never appear in a raw agent event, checked
# case-insensitively and regardless of nesting depth. Deliberately broad
# (covers likely variable-naming choices across Frida/JS, eBPF/C, and C#
# agent code) — a false-positive rejection (a legitimately-named metadata
# field that happens to match) is a bug to fix by renaming the field, never
# a reason to narrow this list.
_FORBIDDEN_FIELD_NAMES = frozenset(
    {
        "key",
        "private_key",
        "privatekey",
        "public_key",
        "publickey",
        "secret_key",
        "secretkey",
        "master_key",
        "masterkey",
        "master_secret",
        "mastersecret",
        "session_key",
        "sessionkey",
        "plaintext",
        "cleartext",
        "ciphertext",
        "iv",
        "nonce",
        "password",
        "passwd",
        "token",
        "cert_body",
        "certbody",
        "certificate_body",
        "raw_memory",
        "memory_dump",
        "key_bytes",
        "keybytes",
    }
)

# Legitimate metadata values (an algorithm name, a curve, a function name, a
# cipher suite string) are always short. Anything longer is blob-shaped —
# ciphertext, a key, a certificate body, a memory region — and is rejected
# outright rather than trusted because its field name happened to look safe.
MAX_METADATA_STRING_LENGTH = 256


class SecretMaterialRejected(Exception):
    """A raw agent event was rejected.

    The message names the violation (field name or path), never the value.
    """


def validate_raw_agent_event(raw: dict[str, object], *, _path: str = "") -> None:
    """Raise `SecretMaterialRejected` if the event has a forbidden field or an over-long value.

    Recurses into dicts and lists. Call before building a `DynamicEvent` from agent output.
    """
    for key, value in raw.items():
        field_path = f"{_path}.{key}" if _path else key
        if key.strip().lower().replace("-", "_") in _FORBIDDEN_FIELD_NAMES:
            msg = f"forbidden field name at {field_path!r}"
            raise SecretMaterialRejected(msg)
        _validate_value(value, field_path)


def _validate_value(value: object, field_path: str) -> None:
    if isinstance(value, str):
        if len(value) > MAX_METADATA_STRING_LENGTH:
            msg = f"value too long at {field_path!r} ({len(value)} chars)"
            raise SecretMaterialRejected(msg)
        return
    if isinstance(value, bytes | bytearray):
        # Metadata is never raw bytes — a collector reporting e.g. a key
        # size or a NID does so as an int or a resolved string, never as
        # the bytes it read off the wire. Any bytes value at all is
        # rejected, regardless of length.
        msg = f"raw bytes value at {field_path!r} — metadata must be scalar or string"
        raise SecretMaterialRejected(msg)
    if isinstance(value, dict):
        validate_raw_agent_event(value, _path=field_path)
        return
    if isinstance(value, list | tuple):
        for index, item in enumerate(value):
            _validate_value(item, f"{field_path}[{index}]")
