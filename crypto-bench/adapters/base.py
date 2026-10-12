"""Adapter contract (spec section 9) and the shared, measured process runner.

    class Adapter:
        name, version (recorded in every result), categories (what the tool claims)
        available()  -> (bool, reason)          honest: never pretend
        run(input_path, workdir, timeout_s) -> RawResult      raw tool words are stored verbatim
        normalise(raw) -> ToolOutput             mapping into the vocabulary lives here and only here

Every run is measured: wall-clock seconds and peak resident memory of the tool's process tree.
Tools that live in WSL are started through tools/measure.py (resource.getrusage), Windows tools through psutil.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scorer.matcher import ToolFinding, ToolOutput  # noqa: E402
from scorer.vocabulary import Vocabulary  # noqa: E402

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None

WSL_DISTRO = os.environ.get("BENCH_WSL_DISTRO", "Ubuntu")
IS_WINDOWS = sys.platform == "win32"


@dataclass
class RawResult:
    input_path: str
    cmd: str = ""
    exit_code: int = 0
    stdout: str = ""
    stderr: str = ""
    duration_s: float = 0.0
    peak_rss_kb: int = 0
    error: Optional[str] = None       # tool failed to process the input
    timeout: bool = False
    skipped: Optional[str] = None     # tool declined (e.g. input type/size outside what it claims)
    extra: Dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return not self.error and not self.timeout and not self.skipped

    def to_json(self) -> Dict[str, Any]:
        return asdict(self)


def to_wsl_path(p: Path | str) -> str:
    s = str(p).replace("\\", "/")
    m = re.match(r"^([A-Za-z]):/(.*)$", s)
    return f"/mnt/{m.group(1).lower()}/{m.group(2)}" if m else s


def _kill_tree(proc):
    try:
        if psutil:
            parent = psutil.Process(proc.pid)
            for c in parent.children(recursive=True):
                c.kill()
            parent.kill()
        else:
            proc.kill()
    except Exception:
        pass


def exec_windows(argv: List[str], timeout_s: int, cwd: Optional[Path] = None, env: Optional[Dict[str, str]] = None) -> Tuple[int, str, str, float, int, bool]:
    t0 = time.time()
    e = dict(os.environ)
    e.update(env or {})
    p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd=cwd, env=e, text=True, encoding="utf-8", errors="replace")
    peak = 0
    timed_out = False
    import threading
    out_buf: List[str] = []
    err_buf: List[str] = []
    t_out = threading.Thread(target=lambda: out_buf.append(p.stdout.read()), daemon=True)
    t_err = threading.Thread(target=lambda: err_buf.append(p.stderr.read()), daemon=True)
    t_out.start(); t_err.start()
    while p.poll() is None:
        if psutil:
            try:
                pr = psutil.Process(p.pid)
                rss = pr.memory_info().rss + sum(c.memory_info().rss for c in pr.children(recursive=True))
                peak = max(peak, rss)
            except Exception:
                pass
        if time.time() - t0 > timeout_s:
            timed_out = True
            _kill_tree(p)
            break
        time.sleep(0.02)
    p.wait()
    t_out.join(5); t_err.join(5)
    return p.returncode, "".join(out_buf), "".join(err_buf), time.time() - t0, peak // 1024, timed_out


def exec_wsl(argv: List[str], timeout_s: int, env: Optional[Dict[str, str]] = None) -> Tuple[int, str, str, float, int, bool]:
    """Run inside WSL through tools/measure.py, which reports wall time and peak RSS of the child on its last stderr line."""
    helper = to_wsl_path(ROOT / "tools" / "measure.py")
    envs = [f"{k}={v}" for k, v in (env or {}).items()]
    # --exec, not "--": with "--" wsl.exe hands the joined arguments to a shell first, which expands `$var`
    # and `$$` before an inner `bash -c` script ever sees them (CryptoAnalysis lost --reportPath that way).
    cmd = ["wsl", "-d", WSL_DISTRO, "-u", "root", "--exec", "python3", helper, str(timeout_s)] + (["env"] + envs if envs else []) + argv
    t0 = time.time()
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout_s + 60)
    except subprocess.TimeoutExpired:
        return -9, "", "", time.time() - t0, 0, True
    out = r.stdout.decode("utf-8", "replace")
    err = r.stderr.decode("utf-8", "replace")
    m = re.search(r"\n?@@MEASURE (\{.*\})\s*$", err)
    wall, rss, rc, to = time.time() - t0, 0, r.returncode, False
    if m:
        d = json.loads(m.group(1))
        wall, rss, rc, to = d["wall"], d["rss_kb"], d["rc"], d["timeout"]
        err = err[:m.start()]
    return rc, out, err, wall, rss, to


class Adapter(ABC):
    name: str = "?"
    categories: List[str] = []
    env: str = "windows"          # where the tool runs: windows | wsl | none
    max_bytes: Optional[int] = None   # tool is not asked to process larger inputs (recorded as skipped, not as zero findings)
    accepts: Tuple[str, ...] = ()     # input types (ground-truth `type`) the tool processes at all; empty = all
    default_timeout: int = 120
    max_parallel: int = 0          # 0 = as many as --jobs
    reports_algorithms: bool = True   # False for SBOM/library tools: algorithm-level metrics are not applicable
    description: str = ""
    homepage: str = ""
    licence: str = ""

    def __init__(self) -> None:
        self._version: Optional[str] = None

    # ---- to implement ------------------------------------------------------------------------
    @abstractmethod
    def available(self) -> Tuple[bool, str]:
        ...

    @abstractmethod
    def _version_string(self) -> str:
        ...

    @abstractmethod
    def command(self, input_path: Path, workdir: Path) -> List[str]:
        ...

    @abstractmethod
    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        ...

    # ---- provided ----------------------------------------------------------------------------
    @property
    def version(self) -> str:
        if self._version is None:
            try:
                self._version = self._version_string().strip()
            except Exception as e:  # pragma: no cover
                self._version = f"unknown ({e})"
        return self._version

    def env_vars(self) -> Dict[str, str]:
        """extra environment for the tool process (Windows side) - e.g. PYTHONPATH of a different scanner checkout"""
        return {}

    def prepare(self, input_path: Path, workdir: Path) -> Path:
        """Hook to stage the input (e.g. a directory the tool can scan). Default: the file itself."""
        return input_path

    def run(self, input_path: Path, workdir: Path, timeout_s: int = 120) -> RawResult:
        workdir.mkdir(parents=True, exist_ok=True)
        if self.max_bytes and input_path.stat().st_size > self.max_bytes:
            return RawResult(str(input_path), skipped=f"input {input_path.stat().st_size} bytes exceeds the {self.max_bytes}-byte limit set for {self.name}")
        target = self.prepare(input_path, workdir)
        argv = self.command(target, workdir)
        if self.env == "wsl":
            rc, out, err, wall, rss, to = exec_wsl(argv, timeout_s)
        else:
            rc, out, err, wall, rss, to = exec_windows(argv, timeout_s, cwd=workdir, env=self.env_vars())
        raw = RawResult(str(input_path), cmd=" ".join(argv), exit_code=rc, stdout=out, stderr=err[-4000:], duration_s=round(wall, 3), peak_rss_kb=rss, timeout=to)
        if not to:
            raw.error = self.detect_error(raw)
        return raw

    def detect_error(self, raw: RawResult) -> Optional[str]:
        return f"exit code {raw.exit_code}: {raw.stderr.strip()[-300:]}" if raw.exit_code != 0 else None

    def info(self) -> Dict[str, Any]:
        ok, why = self.available()
        return {"name": self.name, "version": self.version if ok else None, "available": ok, "reason": why, "categories": self.categories,
                "env": self.env, "homepage": self.homepage, "licence": self.licence}
