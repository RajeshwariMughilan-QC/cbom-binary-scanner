"""The canonical dynamic-analysis event contract (Phase 1 of the merged M6
plan — see docs/spikes/0001-ecapture-fork-spike.md for the feasibility
evidence this schema is designed against).

Every collector (eBPF/eCapture, Frida, the CLR profiler, ...) normalizes its
raw observations into :class:`DynamicEvent` before anything downstream ever
sees them. Same "no ``dict[str, Any]`` at any boundary" discipline as
``evidence.py``: every shape here is a frozen dataclass with an explicit
``to_dict()``, and enums stand in for what would otherwise be free strings.

Design rules this schema enforces at the type level, not by convention:

- ``operation`` is mandatory on every event — a collector that can't
  determine even the operation kind has nothing worth reporting.
- ``algorithm`` is optional *only* because some APIs (e.g. a PKCS#11
  provider that won't disclose its mechanism) genuinely cannot expose it —
  never omitted because a collector didn't bother resolving it.
- Every field in :class:`DynamicParameters` is nullable and is populated
  only from a value the target library/runtime itself reported (e.g.
  ``EVP_CIPHER_get_nid`` -> ``OBJ_nid2sn``) — never inferred or guessed.
- Nothing here can carry key material, plaintext, ciphertext, or other
  secret bytes — there is no field shaped to hold one. The untrusted-input
  boundary this schema sits behind is enforced separately, in ``redact.py``,
  before a raw agent event ever reaches these constructors.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from cbom_binary_scanner._internal.evidence import InvokedStatus


class Operation(Enum):
    """What kind of cryptographic operation an event reports. Mandatory on
    every `DynamicEvent` — see module docstring."""

    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"
    SIGN = "sign"
    VERIFY = "verify"
    KEY_AGREEMENT = "key-agreement"
    KEY_GENERATION = "key-generation"
    HASH = "hash"
    MAC = "mac"
    KDF = "kdf"
    TLS_HANDSHAKE = "tls-handshake"
    CERTIFICATE_KEY_LOADING = "certificate-key-loading"


class RuntimeKind(Enum):
    """Which runtime produced an event — determines which collector family
    (`ports.Collector`) was responsible, per the merged plan's collector
    matrix (eBPF/Frida for native, Frida's Java bridge for JVM/Android, the
    CLR profiler for .NET)."""

    NATIVE = "native"
    JVM = "jvm"
    ANDROID = "android"
    DOTNET = "dotnet"


class CollectorFamily(Enum):
    """Which collector implementation produced an event. Distinct from
    `RuntimeKind`: native targets can be served by either `EBPF` or `FRIDA`
    (see docs/spikes/0001-ecapture-fork-spike.md — eBPF stays primary on
    Linux for its static-linking offset resolution, Frida is the fallback
    and the Windows/macOS/Android path). Coverage records carry this per
    hook so "which collector actually fired" is never ambiguous."""

    EBPF = "ebpf"
    FRIDA = "frida"
    CLR_PROFILER = "clr_profiler"
    PKCS11 = "pkcs11"


@dataclass(frozen=True)
class RuntimeLocation:
    """Where an event originated — the dynamic-analysis analogue of
    `evidence.Location`, kept as a separate type because the fields a live
    process can report (a resolved module hash, a stack-hash identity) don't
    overlap cleanly with the static-analysis shape (`file`/`line`/`offset`).

    ``stack_id`` is a stable hash of the call stack at the probe site, not
    the raw stack itself — enough to deduplicate and to correlate against a
    static call-site (e.g. the JNI correlation chain in Phase 4 of the
    merged plan), never a memory dump.
    """

    function: str | None = None
    return_address: str | None = None
    stack_id: str | None = None
    module_path: str | None = None
    module_sha256: str | None = None

    def to_dict(self) -> dict[str, str | None]:
        return {
            "function": self.function,
            "return_address": self.return_address,
            "stack_id": self.stack_id,
            "module_path": self.module_path,
            "module_sha256": self.module_sha256,
        }


@dataclass(frozen=True)
class DynamicParameters:
    """Runtime-observed operation parameters. Every field nullable, populated
    only from a value the library/runtime itself reported — see module
    docstring. Deliberately richer than `evidence.CryptoParameters` (adds
    `group`, `tls_version`, `cipher_suite`, `provider`, `kdf_name`, all
    dynamic-exclusive facts per the architecture doc's six-capability
    boundary) — mapping the subset that survives into an `EvidenceRecord`'s
    `CryptoParameters` is `normalize.py`'s job (Phase 1, not yet built)."""

    key_size_bits: int | None = None
    curve: str | None = None
    group: str | None = None  # DH/TLS negotiated group, e.g. "X25519"
    mode: str | None = None
    padding: str | None = None
    hash_algorithm: str | None = None
    kdf_name: str | None = None
    tls_version: str | None = None
    cipher_suite: str | None = None
    provider: str | None = None  # e.g. "OpenSSL 3.0.13", "PKCS#11/HSM"

    def to_dict(self) -> dict[str, object]:
        return {
            "key_size_bits": self.key_size_bits,
            "curve": self.curve,
            "group": self.group,
            "mode": self.mode,
            "padding": self.padding,
            "hash_algorithm": self.hash_algorithm,
            "kdf_name": self.kdf_name,
            "tls_version": self.tls_version,
            "cipher_suite": self.cipher_suite,
            "provider": self.provider,
        }


_DEFAULT_PARAMETERS = DynamicParameters()


@dataclass(frozen=True)
class DynamicEvent:
    """One validated, safe-to-persist runtime observation.

    Never construct this directly from a raw agent payload — a collector's
    normalization code must pass the raw dict through
    `redact.validate_raw_agent_event` first (agent events are untrusted
    input; see `redact.py`'s module docstring). This type is the boundary
    *after* that check has already passed, which is why it has no field
    shaped to hold key material, plaintext, or ciphertext at all.
    """

    event_id: str
    artifact_sha256: str
    process_id: int
    runtime: RuntimeKind
    collector: CollectorFamily
    operation: Operation
    location: RuntimeLocation
    workload_id: str
    algorithm: str | None = None
    parameters: DynamicParameters = _DEFAULT_PARAMETERS
    observation_status: InvokedStatus = InvokedStatus.OBSERVED
    occurrence_count: int = 1

    def dedup_key(self) -> tuple[object, ...]:
        """`(process, module, location, operation, parameters)` — collectors
        deduplicate repeated identical observations into one event with a
        rising `occurrence_count` rather than emitting unlimited duplicates
        (merged plan, Phase 1 validation rules)."""
        return (
            self.process_id,
            self.location.module_path,
            self.location.function,
            self.location.stack_id,
            self.operation,
            self.algorithm,
            self.parameters,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "event_id": self.event_id,
            "artifact_sha256": self.artifact_sha256,
            "process_id": self.process_id,
            "runtime": self.runtime.value,
            "collector": self.collector.value,
            "operation": self.operation.value,
            "location": self.location.to_dict(),
            "workload_id": self.workload_id,
            "algorithm": self.algorithm,
            "parameters": self.parameters.to_dict(),
            "observation_status": self.observation_status.value,
            "occurrence_count": self.occurrence_count,
        }


@dataclass(frozen=True)
class WorkloadSpec:
    """How to exercise a target so dynamic analysis has something to
    observe (merged plan, Phase 6 — declared in Phase 1 since `plan.py` and
    the orchestrator both need the shape early).

    ``peer`` defaults to ``"stub-tls"`` for server-role targets — restoring
    the original architecture's fake-TLS-peer component (M6.7): a server
    binary with nothing to talk to stalls mid-handshake and the single most
    valuable TLS finding (the negotiated suite/version) is lost. A workload
    author can override with an explicit launch spec (``"custom:..."``) or
    opt out entirely (``"none"``).

    Every collection field is a tuple, never a list or dict, matching
    `evidence.py`'s convention — keeps the dataclass genuinely immutable and
    hashable, not just structurally frozen.
    """

    workload_id: str
    launch: tuple[str, ...]
    timeout_seconds: int
    runtime: RuntimeKind = RuntimeKind.NATIVE
    environment: tuple[tuple[str, str], ...] = ()
    expected_processes: tuple[str, ...] = ()
    expected_modules: tuple[str, ...] = ()
    expected_actions: tuple[str, ...] = ()
    success_condition: str = "exit-code-0"
    peer: str = "stub-tls"

    def to_dict(self) -> dict[str, object]:
        return {
            "workload_id": self.workload_id,
            "launch": list(self.launch),
            "timeout_seconds": self.timeout_seconds,
            "runtime": self.runtime.value,
            "environment": dict(self.environment),
            "expected_processes": list(self.expected_processes),
            "expected_modules": list(self.expected_modules),
            "expected_actions": list(self.expected_actions),
            "success_condition": self.success_condition,
            "peer": self.peer,
        }
