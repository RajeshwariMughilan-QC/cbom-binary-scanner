"""CryptoAnalysis (CogniCrypt SAST, CrySL) and CryptoGuard: static analysers of JVM bytecode that report API *misuse*.

Neither tool inventories the algorithms in use: they report violations of rules.  The adapter extracts the algorithm / parameter values
named in each reported violation (the tool's own words); correct usages therefore produce no finding, which the report shows as low recall
for these tools, not as an adapter bug.  Both run in WSL on OpenJDK 17.  `.class` inputs are wrapped into a one-file jar first."""
import json
import re
import shutil
import zipfile
from pathlib import Path
from typing import List

from .base import Adapter, RawResult, to_wsl_path, exec_wsl
from scorer.matcher import ToolFinding, ToolOutput
from scorer.vocabulary import Vocabulary

JARS = "/root/benchtools/jars"
JAVA8 = "/usr/lib/jvm/java-8-openjdk-amd64/bin/java"
TOKEN = re.compile(r"[A-Za-z][A-Za-z0-9_\-]*(?:/[A-Za-z0-9_\-]+){0,2}")


def values_from_text(text, vocab):
    """algorithm-looking tokens in a violation message that the vocabulary resolves (quoted values and bare names)."""
    out, seen = [], set()
    for tok in TOKEN.findall(text):
        if len(tok) < 3 or tok in seen:
            continue
        seen.add(tok)
        cs = vocab.resolve(tok)
        if cs and cs[0].family not in ("Format",) and tok.lower() not in ("tls", "ssl", "key", "hash", "mode"):
            out.append(tok)
    return out


class _JarAdapter(Adapter):
    env = "wsl"
    accepts = ("jvm",)
    max_bytes = 40 * 1024 * 1024

    def prepare(self, input_path: Path, workdir: Path) -> Path:
        workdir.mkdir(parents=True, exist_ok=True)
        if input_path.suffix == ".class":
            jar = workdir / "wrapped.jar"
            with zipfile.ZipFile(jar, "w") as z:
                z.write(input_path, "BenchApp.class")
            return jar
        if input_path.suffix == ".war":
            jar = workdir / "wrapped.jar"
            shutil.copyfile(input_path, jar)
            return jar
        return input_path


class CryptoAnalysisAdapter(_JarAdapter):
    name = "cryptoanalysis"
    categories = ["jvm-api"]
    description = "CryptoAnalysis 5.0.1 (Fraunhofer IEM / CROSSING TU Darmstadt), CrySL JCA ruleset shipped with the release"
    homepage = "https://github.com/CROSSINGTUD/CryptoAnalysis"
    licence = "EPL-2.0"

    def available(self):
        rc, out, err, *_ = exec_wsl(["bash", "-c", f"test -f {JARS}/HeadlessJavaScanner.jar && test -d {JARS}/rules && java -version 2>&1 | head -1"], 60)
        ok = rc == 0 and "version" in (out + err)
        return ok, "" if ok else f"{JARS}/HeadlessJavaScanner.jar or rules missing (tools/install_java_tools.sh)"

    def _version_string(self):
        return "CryptoAnalysis 5.0.1 (HeadlessJavaScanner) + JavaCryptographicArchitecture rules 5.0.1"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        sc = ("d=/tmp/ca_$$; mkdir -p $d; java -Xmx2g -jar " + JARS + "/HeadlessJavaScanner.jar --appPath '" + to_wsl_path(input_path) +
              "' --rulesDir " + JARS + "/JavaCryptographicArchitecture.zip --cg CHA --reportFormat CSV,CMD --reportPath $d 2>&1 | tail -n 200; echo '@@CSV'; cat $d/*.csv 2>/dev/null")
        return ["bash", "-c", sc]

    def detect_error(self, raw):
        if "Exception in thread" in raw.stdout or "Could not" in raw.stdout[:2000]:
            return "tool error: " + raw.stdout.strip()[:300]
        return None

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok:
            return out
        text = raw.stdout.split("@@CSV", 1)[-1] if "@@CSV" in raw.stdout else raw.stdout
        seen = set()
        for m in re.finditer(r'with value "([^"]+)"', text):
            v = m.group(1)
            if v not in seen and vocab.resolve(v):
                seen.add(v)
                out.findings.append(ToolFinding(name=v, evidence="CrySL violation message: value " + v))
        return out


class CryptoGuardAdapter(_JarAdapter):
    name = "cryptoguard"
    categories = ["jvm-api"]
    description = "CryptoGuard 04.05.03 (jar mode), Default/CSV output"
    homepage = "https://github.com/CryptoGuardOSS/cryptoguard"
    licence = "GPL-3.0"

    def available(self):
        return False, ("CryptoGuard 04.05.03 runs under JRE 8 but throws NullPointerException / 'main class path is not included' on every jar this benchmark produces (default-package "
                       "classes, javac --release 8 and 17), with or without -main; it needs a full project layout. Tried in this environment; not fabricating results")

    def _version_string(self):
        return "CryptoGuard 04.05.03_2020-11-25"

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        sc = ("d=/tmp/ca_$$; mkdir -p $d; " + JAVA8 + " -Xmx2g -jar " + JARS + "/cryptoguard.jar -in jar -s '" + to_wsl_path(input_path) + "' -m D -o $d/out.txt -new -n -VX 2>/dev/null | tail -n 300; echo '@@OUT'; cat $d/out.txt 2>/dev/null")
        return ["bash", "-c", sc]

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        out = ToolOutput()
        if not raw.ok:
            return out
        text = raw.stdout.split("@@OUT", 1)[-1] if "@@OUT" in raw.stdout else raw.stdout
        for line in text.splitlines():
            if re.search(r"(Rule|Issue|Vulnerab|Found|Insecure|Weak|Broken|Hash|Cipher|Algorithm)", line, re.I):
                for v in values_from_text(line, vocab):
                    out.findings.append(ToolFinding(name=v, evidence=line[:200]))
        return out
