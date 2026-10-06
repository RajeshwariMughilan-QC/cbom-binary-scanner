"""cbomkit-theia (PQCA/IBM) - directory/image analyser: certificates, keys, secrets, openssl.cnf, java.security."""
import json
import shutil
from pathlib import Path
from typing import List

from .base import Adapter, RawResult, to_wsl_path, exec_wsl
from .cbom_common import read_cbom
from scorer.matcher import ToolOutput
from scorer.vocabulary import Vocabulary

BIN = "/root/benchtools/bin/cbomkit-theia"


class CbomkitTheiaAdapter(Adapter):
    name = "cbomkit-theia"
    categories = ["containers", "keystore", "certs", "config-tls"]
    env = "wsl"
    accepts = ("cert", "key", "keystore", "config", "container", "firmware")
    description = "cbomkit-theia: enriches a CBOM from a directory or image (installed with `go install github.com/cbomkit/cbomkit-theia@latest`)"
    homepage = "https://github.com/cbomkit/cbomkit-theia"
    licence = "Apache-2.0"

    def available(self):
        rc, out, err, *_ = exec_wsl([BIN, "--help"], 30)
        ok = "cbomkit-theia" in (out + err).lower() or "CBOMkit-theia" in out
        return ok, "" if ok else "cbomkit-theia not installed (tools/install_go.sh)"

    def _version_string(self):
        rc, out, err, *_ = exec_wsl(["bash", "-c", "export GOPATH=/root/gopath; ls /root/gopath/pkg/mod/github.com/cbomkit/ | head -1"], 30)
        return "cbomkit-theia " + (out.strip() or "go-install@latest")

    def prepare(self, input_path: Path, workdir: Path) -> Path:
        stage = workdir / "stage"
        if stage.exists():
            shutil.rmtree(stage)
        stage.mkdir(parents=True)
        shutil.copyfile(input_path, stage / input_path.name)
        return stage

    def command(self, input_path: Path, workdir: Path) -> List[str]:
        return [BIN, "dir", to_wsl_path(input_path)]

    def detect_error(self, raw):
        if raw.exit_code != 0:
            return f"exit {raw.exit_code}: {raw.stderr.strip()[-250:]}"
        try:
            json.loads(raw.stdout)
        except Exception as e:
            return f"unparseable output: {e}"

    def normalise(self, raw: RawResult, vocab: Vocabulary) -> ToolOutput:
        if not raw.ok:
            return ToolOutput()
        return read_cbom(json.loads(raw.stdout))
