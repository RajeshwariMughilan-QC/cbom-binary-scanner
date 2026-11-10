"""Run Ghidra headless with `ghidra/CryptoFacts.java` on one binary; return its facts.

Optional and off by default (`cbom-scan --ghidra`). Ghidra is not a Python dependency: it is
found at `GhidraOptions.home`, else `$GHIDRA_HOME` / `$GHIDRA_INSTALL_DIR`. Ghidra 12 needs a
JDK 21: `GhidraOptions.java_home`, else `$CBOM_GHIDRA_JAVA_HOME`, else `$JAVA_HOME` (a wrong JDK
makes Ghidra's launcher ask a question; stdin is closed, so it fails rather than waits).

A run is cached under the binary's SHA-256 and the script's: scanning the same binary again,
or the same library in another container, costs nothing. A run past `timeout` is killed with
its whole process tree. Every outcome is returned, never raised: the scan goes on without
parameters and its coverage says why.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from pathlib import Path

from cbom_binary_scanner._internal.params.binary_roots import binary_roots
from cbom_binary_scanner._internal.params.rules import load_rules

SCRIPT = "CryptoFacts.java"
# The call graph for call-site reachability, in the same session (dossier 0027).
GRAPH_SCRIPT = "ReachGraph.java"
DEFAULT_TIMEOUT_SECONDS = 7200


@dataclass(frozen=True)
class GhidraOptions:
    home: Path | None = None
    java_home: Path | None = None
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    cache_dir: Path | None = None  # None: ~/.cache/cbom-scanner/ghidra (or $CBOM_GHIDRA_CACHE)
    callers: str = "@crypto-callers"  # which functions to decompile (a regex, or the default)


@dataclass(frozen=True)
class GhidraRun:
    """`status`: ok | not_found | timeout | failed. `facts` is empty unless ok."""

    status: str
    seconds: float
    detail: str = ""
    cached: bool = False
    facts: tuple[dict[str, object], ...] = field(default=(), repr=False)
    graph: dict[str, object] | None = field(default=None, repr=False)  # ReachGraph.java output


def _script_dir() -> Path:
    return Path(str(resources.files("cbom_binary_scanner._internal.params").joinpath("ghidra")))


def script_digest() -> str:
    both = b"".join((_script_dir() / name).read_bytes() for name in (SCRIPT, GRAPH_SCRIPT))
    return hashlib.sha256(both).hexdigest()[:16]


@cache
def watched_structs() -> str:
    """The struct types a Go rule reads (`crypto/tls.Config`, golang-jwt's `Token`), joined by
    commas: CryptoFacts.java reports the field stores into each."""
    return ",".join(sorted({r.struct for r in load_rules("go").rules if r.struct}))


def cache_key(digest: str, options: GhidraOptions) -> str:
    """A cached run's name: the binary, both scripts, which functions, which structs."""
    structs = hashlib.sha256(watched_structs().encode()).hexdigest()[:8]
    return f"{digest}-{script_digest()}-{_callers_key(options)}-{structs}"


def _read_graph(path: Path) -> dict[str, object] | None:
    if not path.is_file():
        return None
    try:
        loaded = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError:
        return None
    return loaded if isinstance(loaded, dict) else None


def find_ghidra(options: GhidraOptions) -> Path | None:
    candidates = [options.home, os.environ.get("GHIDRA_HOME"), os.environ.get("GHIDRA_INSTALL_DIR")]
    for candidate in candidates:
        if candidate and (Path(candidate) / "support").is_dir():
            return Path(candidate)
    return None


def _launcher(home: Path) -> Path:
    return home / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")


def _cache_dir(options: GhidraOptions) -> Path:
    if options.cache_dir is not None:
        return options.cache_dir
    if env := os.environ.get("CBOM_GHIDRA_CACHE"):
        return Path(env)
    return Path.home() / ".cache" / "cbom-scanner" / "ghidra"


def _environment(options: GhidraOptions) -> dict[str, str]:
    env = dict(os.environ)
    java = options.java_home or os.environ.get("CBOM_GHIDRA_JAVA_HOME")
    if java:
        env["JAVA_HOME"] = str(java)
        env["PATH"] = str(Path(java) / "bin") + os.pathsep + env.get("PATH", "")
    return env


def _kill_tree(process: subprocess.Popen[bytes]) -> None:
    if os.name == "nt":
        subprocess.run(  # noqa: S603 — fixed argv
            ["taskkill", "/T", "/F", "/PID", str(process.pid)],  # noqa: S607
            capture_output=True,
            check=False,
        )
    else:
        os.killpg(process.pid, signal.SIGKILL)
    process.wait()


def _read_facts(path: Path) -> tuple[dict[str, object], ...]:
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    return tuple(json.loads(line) for line in lines if line.strip())


def run_ghidra(binary: Path, options: GhidraOptions) -> GhidraRun:
    """Facts for `binary`, from the cache or a fresh headless run."""
    started = time.monotonic()
    home = find_ghidra(options)
    if home is None:
        return GhidraRun(
            "not_found", 0.0, "Ghidra not found: pass --ghidra-home or set GHIDRA_HOME"
        )
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    cached = _cache_dir(options) / f"{cache_key(digest, options)}.jsonl"
    cached_graph = cached.with_suffix(".graph.json")
    if cached.is_file():
        facts_cached, graph_cached = _read_facts(cached), _read_graph(cached_graph)
        return GhidraRun("ok", 0.0, "cached", cached=True, facts=facts_cached, graph=graph_cached)

    # Best-effort cleanup: on Windows a killed Ghidra's Java can hold its files a moment longer,
    # and a leftover scratch folder must not turn a timeout into a crash.
    with tempfile.TemporaryDirectory(prefix="cbom-ghidra-", ignore_cleanup_errors=True) as scratch:
        work = Path(scratch)
        facts = work / "facts.jsonl"
        graph = work / "graph.json"
        roots = work / "roots.txt"
        spec = binary_roots(binary)
        if spec is not None:
            roots.write_text(spec.to_text(), encoding="utf-8")
        log = work / "ghidra.log"
        command = [
            str(_launcher(home)),
            str(work),
            "p",
            "-import",
            str(binary),
            "-overwrite",
            "-deleteProject",
            "-scriptPath",
            str(_script_dir()),
            "-postScript",
            SCRIPT,
            str(facts),
            options.callers,
            watched_structs(),
            "-postScript",
            GRAPH_SCRIPT,
            str(graph),
            *([str(roots)] if spec is not None else []),
        ]
        with open(log, "wb") as out:
            process = subprocess.Popen(  # noqa: S603 — argv built here, no shell
                command,
                stdout=out,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                env=_environment(options),
                start_new_session=os.name != "nt",
            )
            try:
                process.wait(timeout=options.timeout_seconds)
            except subprocess.TimeoutExpired:
                _kill_tree(process)
                return GhidraRun(
                    "timeout",
                    time.monotonic() - started,
                    f"Ghidra stopped after {options.timeout_seconds}s",
                )
        text = log.read_text(encoding="utf-8", errors="replace")
        if "CRYPTOFACTS " not in text or not facts.exists():
            tail = " | ".join(line.strip() for line in text.splitlines()[-3:])
            return GhidraRun(
                "failed", time.monotonic() - started, f"CryptoFacts did not finish: {tail}"
            )
        cached.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(facts, cached)
        if graph.is_file():
            shutil.copyfile(graph, cached_graph)
        return GhidraRun(
            "ok", time.monotonic() - started, facts=_read_facts(facts), graph=_read_graph(graph)
        )


def callers_of(names: Iterable[str], options: GhidraOptions) -> GhidraOptions:
    """`options`, decompiling only functions that call one of `names` (a C API list).

    The list goes to a file named by its own digest in the cache directory (the script reads
    `@callers-of-file:<path>`), so a changed list is a different cache key, and an unchanged
    one the same. A caller selection the user chose (`--ghidra-callers`) is kept."""
    if options.callers != GhidraOptions().callers:
        return options
    text = "".join(f"{n}\n" for n in sorted(set(names)))
    path = _cache_dir(options) / f"apis-{hashlib.sha256(text.encode()).hexdigest()[:16]}.txt"
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return dataclasses.replace(options, callers=f"@callers-of-file:{path}")


def _callers_key(options: GhidraOptions) -> str:
    return hashlib.sha256(options.callers.encode()).hexdigest()[:8]


if __name__ == "__main__":  # pragma: no cover - manual check: python -m ... <binary>
    result = run_ghidra(Path(sys.argv[1]), GhidraOptions())
    print(result.status, f"{result.seconds:.0f}s", result.detail, len(result.facts), "facts")
