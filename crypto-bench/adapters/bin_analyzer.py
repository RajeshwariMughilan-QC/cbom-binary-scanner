"""bin-analyzer: our scanner as shipped -- the `qdrishti/bin-analyzer` image that QDrishti runs as scanner #13.

The benchmark talks to the container exactly as QDrishti does (HTTP `POST /scan`), and scores the
scanner's own detailed CycloneDX 1.7 CBOM (`native_cbom` in the answer). The QDrishti-format CBOM the
container also returns is kept in the stored raw result for the CSV export.

Settings (environment):
    BIN_ANALYZER_URL        service address              (default http://127.0.0.1:8200)
    BIN_ANALYZER_TOKEN      Bearer token, if the service has SCANNER_TOKEN set
    BIN_ANALYZER_IMAGE      image to start when nothing answers (default qdrishti/bin-analyzer:0.1.0)
    BIN_ANALYZER_AUTOSTART  1 = start the image on a loopback port when the service is down (default 1)
    BENCH_GHIDRA            1 / 0 = Ghidra deep mode (call-site parameters: key sizes, modes, curves passed as
                            arguments; reachability) on / off; default 1, sent explicitly with every request
    BIN_ANALYZER_CONTAINERS number of containers (default 3) on consecutive loopback ports from BIN_ANALYZER_URL's
                            port. Each request takes a free container, so one slow file never queues the others;
                            a container whose request timed out is restarted before it is used again.

Peak memory is the client's, not the container's: the container is one long-lived process.
"""
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from .base import Adapter, RawResult
from scorer.matcher import ToolFinding, ToolOutput
from scorer.vocabulary import Vocabulary

CLIENT = Path(__file__).with_name("bin_analyzer_client.py")
CONTAINER = "crypto-bench-bin-analyzer"


def service_url() -> str:
    return os.environ.get("BIN_ANALYZER_URL", "http://127.0.0.1:8200").rstrip("/")


def ghidra_flag() -> str:
    """'1' (default) or '0': Ghidra deep mode, which is what recovers call-site parameters"""
    return "0" if os.environ.get("BENCH_GHIDRA", "1").strip().lower() in ("0", "false", "off") else "1"


def n_containers() -> int:
    return max(1, int(os.environ.get("BIN_ANALYZER_CONTAINERS", "3")))


def endpoints() -> List[tuple]:
    """[(container name, url)]; the first is the single container on BIN_ANALYZER_URL"""
    m = re.match(r"(.*):(\d+)$", service_url())
    base, port = (m.group(1), int(m.group(2))) if m else (service_url(), 8200)
    return [(CONTAINER if i == 0 else f"{CONTAINER}-{i + 1}", f"{base}:{port + i}") for i in range(n_containers())]


def image() -> str:
    return os.environ.get("BIN_ANALYZER_IMAGE", "qdrishti/bin-analyzer:0.1.0")


def health(timeout: float = 4.0, url: Optional[str] = None) -> Optional[Dict[str, Any]]:
    try:
        with urllib.request.urlopen(f"{url or service_url()}/health", timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except Exception:
        return None


def start_container(name: str = CONTAINER, url: Optional[str] = None) -> str:
    """Start the image as `name` on the loopback port of `url`; '' on success, else the reason."""
    url = url or service_url()
    port = re.search(r":(\d+)$", url)
    port = port.group(1) if port else "8200"
    def docker(*a):
        return subprocess.run(["docker", *a], capture_output=True, text=True)
    if docker("version", "--format", "{{.Server.Version}}").returncode != 0:
        return "Docker is not running (start Docker Desktop)"
    if docker("image", "inspect", image()).returncode != 0:
        return (f"image {image()} not built: docker build -t {image()} "
                "E:/QClairVoyance/QuantShield-Code-Scanner/scanners/bin-analyzer")
    if docker("container", "inspect", name).returncode == 0:
        docker("start", name)
    else:
        mem = os.environ.get("BIN_ANALYZER_MEMORY", "")        # e.g. 12g: cap per container on a shared server
        # BIN_ANALYZER_NETWORK=host: for hosts whose firewall drops host -> bridge traffic; the service then listens on
        # 127.0.0.1:<port> of the host itself instead of a published port
        hostnet = os.environ.get("BIN_ANALYZER_NETWORK", "") == "host"
        net = ["--network", "host"] if hostnet else ["-p", f"127.0.0.1:{port}:8200"]
        r = docker("run", "-d", "--name", name, *(["--memory", mem] if mem else []), *net,
                   "-v", "crypto-bench-ghidra-cache:/cache", "--tmpfs", "/tmp",
                   "--tmpfs", "/home/scanner:uid=10001,gid=10001", image(),
                   *(["serve", "--host", "127.0.0.1", "--port", port] if hostnet else []))
        if r.returncode != 0:
            return f"docker run failed: {r.stderr.strip()[-300:]}"
    for _ in range(90):
        if health(url=url):
            return ""
        time.sleep(1)
    return f"{name} started but {url}/health does not answer"


def restart_container(name: str, url: str) -> None:
    """after a client timeout the container keeps scanning; restart it so the next file gets the whole container"""
    subprocess.run(["docker", "restart", "-t", "5", name], capture_output=True, text=True)
    for _ in range(90):
        if health(url=url):
            return
        time.sleep(1)


def response(raw: RawResult) -> Optional[Dict[str, Any]]:
    if not raw.ok or not raw.stdout.strip():
        return None
    return json.loads(raw.stdout)


def native_cbom(raw: RawResult) -> Optional[Dict[str, Any]]:
    """the scanner's own CycloneDX 1.7 CBOM (detailed); None when the run failed"""
    r = response(raw)
    if r is None:
        return None
    if "native_cbom" not in r and "components" in r:
        return r            # a stored result of the same scanner run locally (results of the earlier `cbom-scan` adapter)
    return r.get("native_cbom") or {"components": []}


def qdrishti_format_cbom(raw: RawResult) -> Optional[Dict[str, Any]]:
    """the same result in QDrishti's CBOM shape, as the dashboard receives it"""
    r = response(raw)
    return None if r is None else r.get("cbom")


def _props(comp: Dict[str, Any]) -> Dict[str, str]:
    return {p["name"]: p["value"] for p in comp.get("properties", []) if "name" in p}


class BinAnalyzerAdapter(Adapter):
    name = "bin-analyzer"
    categories = ["native-constants", "native-symbols", "native-api", "native-library-content", "jvm-api", "android-api", "android-native",
                  "dotnet-api", "python-api", "javascript-api", "php-api", "ruby-api", "config-tls", "config-ssh", "keystore", "certs", "ssh-keys", "containers", "library-version"]
    env = "windows"
    default_timeout = 2400          # Ghidra deep mode: up to BIN_ANALYZER_GHIDRA_TIMEOUT (1800 s) per binary, plus transfer
    description = "cbom-binary-scanner in the qdrishti/bin-analyzer image (QDrishti scanner #13), detailed CycloneDX 1.7 CBOM"
    homepage = "internal: E:/QClairVoyance/QuantShield-Code-Scanner/scanners/bin-analyzer"
    licence = "internal"

    _pool: "Optional[queue.Queue]" = None      # free (container name, url) pairs
    _local = threading.local()

    @property
    def parallel(self) -> int:
        return n_containers()

    def available(self):
        eps = endpoints()
        for name, url in eps:
            if health(url=url):
                continue
            if os.environ.get("BIN_ANALYZER_AUTOSTART", "1") != "1":
                return False, f"{url} does not answer (BIN_ANALYZER_AUTOSTART=0)"
            why = start_container(name, url)
            if why:
                return False, why
        if BinAnalyzerAdapter._pool is None:
            q: queue.Queue = queue.Queue()
            for e in eps:
                q.put(e)
            BinAnalyzerAdapter._pool = q
        return True, ""

    def _version_string(self):
        h = health() or {}
        img = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image()], capture_output=True, text=True).stdout.strip()
        return f"{h.get('name', 'bin-analyzer')} {h.get('version', '?')} image {img.split(':')[-1][:12] or '?'} ghidra={ghidra_flag()}"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        url = getattr(self._local, "url", None) or service_url()
        return [sys.executable, str(CLIENT), url, str(input_path), "--ghidra", ghidra_flag()]

    def run(self, input_path: Path, workdir: Path, timeout_s: int = 120) -> RawResult:
        """one request per container at a time: take a free container, give it back afterwards"""
        pool = BinAnalyzerAdapter._pool
        if pool is None:
            return super().run(input_path, workdir, timeout_s)
        name, url = pool.get()
        self._local.url = url
        try:
            raw = super().run(input_path, workdir, timeout_s)
            if raw.timeout or "cannot reach" in (raw.stderr or ""):
                restart_container(name, url)
            raw.cmd += f"  [container {name}]"
            return raw
        finally:
            self._local.url = None
            pool.put((name, url))

    def detect_error(self, raw: RawResult) -> Optional[str]:
        if raw.exit_code != 0:
            return f"exit {raw.exit_code}: {raw.stderr.strip()[-300:]}"
        try:
            json.loads(raw.stdout)
        except Exception as e:
            return f"unparseable output: {e}"
        return None

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        doc = native_cbom(raw)
        if doc is None:
            return out
        for comp in doc.get("components", []):
            cp = comp.get("cryptoProperties") or {}
            at = cp.get("assetType")
            props = _props(comp)
            if at is None:
                if comp.get("name") and comp.get("type") == "library":
                    out.libraries.append((comp["name"], comp.get("version")))
                continue
            if at == "algorithm":
                if props.get("cbom:usage") == "runtime-provided":
                    continue  # D24: a bundled interpreter's / library's algorithms, not the program's
                ap = cp.get("algorithmProperties", {})
                params: Dict[str, Any] = {}
                psi = ap.get("parameterSetIdentifier")
                if psi and str(psi).isdigit():
                    params["key_bits"] = int(psi)
                for src, dst in (("mode", "mode"), ("curve", "curve"), ("padding", "padding")):
                    if ap.get(src):
                        params[dst] = ap[src]
                name = comp.get("name") or ap.get("algorithmFamily") or ""
                if not vocab.resolve(name) and ap.get("algorithmFamily"):
                    name = ap["algorithmFamily"]
                out.findings.append(ToolFinding(name=name, params=params, confidence=props.get("cbom:confidence")))
            elif at == "certificate":
                sig = props.get("cbom:certificate_signature_algorithm")
                if sig:
                    out.findings.append(ToolFinding(name=sig))
                ka = props.get("cbom:certificate_key_algorithm")
                kb = props.get("cbom:certificate_key_size_bits")
                if ka:
                    p = {"key_bits": int(kb)} if kb and kb.isdigit() else {}
                    if props.get("cbom:certificate_curve"):
                        p["curve"] = props["cbom:certificate_curve"]
                    out.findings.append(ToolFinding(name=ka, params=p))
            elif at == "protocol":
                pp = cp.get("protocolProperties", {})
                t, v = pp.get("type", ""), pp.get("version", "")
                if t:
                    nm = f"{t.upper()}-{v}" if v else t.upper()
                    out.protocols.append((nm, "enabled"))
                    out.findings.append(ToolFinding(name=nm))
            elif at == "related-crypto-material":
                rp = cp.get("relatedCryptoMaterialProperties", {})
                alg = props.get("cbom:algorithm") or comp.get("name")
                if alg:
                    p = {"key_bits": int(rp["size"])} if str(rp.get("size", "")).isdigit() else {}
                    out.findings.append(ToolFinding(name=alg, params=p))
            for w in weakness_ids(props.get("cbom:protocol_weaknesses", "")):
                if w not in out.weaknesses:
                    out.weaknesses.append(w)
        return out


_PROTO_WEAK = {"SSLV3": "sslv3-enabled", "TLSV1.0": "tls-1.0-enabled", "TLSV1": "tls-1.0-enabled", "TLSV1.1": "tls-1.1-enabled"}


def weakness_ids(value: str) -> List[str]:
    """Benchmark weakness ids from the scanner's `cbom:protocol_weaknesses` items.

    Items look like `kind:name (reason)`, separated by `;` or newlines. Only
    scanner-flagged items are used. SSH names use the ssh-audit adapter's table."""
    from .sshnames import ssh_to_vocab
    out: List[str] = []
    for item in re.split(r";\s*|\n", value or ""):
        m = re.match(r"\s*([a-z-]+):(\S+)", item)
        if not m:
            continue
        kind, name = m.group(1), m.group(2)
        if kind in ("ssh-enc", "ssh-kex", "ssh-mac", "ssh-key"):
            r = ssh_to_vocab(name)
            if r and r[2]:
                out.append(r[2])
        elif kind == "protocol" and name.upper() in _PROTO_WEAK:
            out.append(_PROTO_WEAK[name.upper()])
        elif kind == "cipher":
            u = name.upper()
            if "RC4" in u:
                out.append("weak-cipher-rc4")
            if "DES-CBC3" in u or "3DES" in u or "DES-EDE" in u:
                out.append("weak-cipher-3des")
            elif re.search(r"(^|-)DES-CBC-", u + "-"):
                out.append("weak-cipher-des")
            if "NULL" in u:
                out.append("weak-cipher-null")
            if u.startswith("EXP"):
                out.append("weak-cipher-export")
        elif kind == "ssh-private-key" and name == "unencrypted":
            out.append("private-key-unencrypted")
    return out
