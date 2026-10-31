"""Dynamic-analysis event schema (M6; feasibility: docs/spikes/0001-ecapture-fork-spike.md).

Every collector normalises observations into `DynamicEvent`. As in
`evidence.py`: frozen dataclasses with explicit `to_dict()`, enums instead
of free strings.

Rules:
- `operation` is required on every event.
- `algorithm` is optional only when the API cannot expose it (e.g. some PKCS#11).
- `DynamicParameters` fields come only from values the library reported
  (e.g. `EVP_CIPHER_get_nid` -> `OBJ_nid2sn`), never inferred.
- No field can hold key material or other secret bytes; `redact.py`
  validates raw agent output first.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from cbom_binary_scanner._internal.evidence import InvokedStatus


class Operation(Enum):
    """Kind of crypto operation an event reports. Required on every event."""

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
    """Runtime that produced an event (native, JVM/Android, .NET); decides the collector."""

    NATIVE = "native"
    JVM = "jvm"
    ANDROID = "android"
    DOTNET = "dotnet"


class CollectorFamily(Enum):
    """Collector that produced an event.

    Native targets can use `EBPF` (primary on Linux, handles static linking) or
    `FRIDA` (Windows/macOS/Android). Recorded per hook in coverage."""

    EBPF = "ebpf"
    FRIDA = "frida"
    CLR_PROFILER = "clr_profiler"
    PKCS11 = "pkcs11"


@dataclass(frozen=True)
class RuntimeLocation:
    """Where an event originated in the process (runtime counterpart of `evidence.Location`).

    `stack_id` is a stable hash of the call stack, never the stack itself.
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
    """Runtime operation parameters, all nullable and library-reported.

    Adds `group`, `tls_version`, `cipher_suite`, `provider` and `kdf_name` to
    `evidence.CryptoParameters`; `normalize.py` maps the overlap."""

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
    """One validated runtime observation, safe to persist.

    Build only after `redact.validate_raw_agent_event`. Has no field for key
    material, plaintext or ciphertext.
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
        """`(process, module, location, operation, parameters)`, used to fold repeats."""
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
    """How to exercise a target so there is something to observe.

    `peer` defaults to `"stub-tls"` for servers, so a handshake completes and the
    negotiated suite is seen. Use `"custom:..."` to override or `"none"` to opt out.
    Collections are tuples, keeping the dataclass immutable and hashable.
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
