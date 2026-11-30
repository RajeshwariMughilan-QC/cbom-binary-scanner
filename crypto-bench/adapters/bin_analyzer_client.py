"""Sends one artifact to the bin-analyzer container and prints its JSON answer.

This is the path QDrishti itself uses (`qdrishti bin-analyzer` -> POST /scan), so the benchmark
measures the shipped image, not a local checkout.

    python bin_analyzer_client.py <url> <artifact> [--ghidra 0|1]

Prints {"cbom": <QDrishti-format CBOM>, "native_cbom": <the scanner's own CycloneDX 1.7 CBOM>,
"summary", "files_scanned", "errors", "ghidra"} on stdout. Exit 1 with the reason on stderr
when the service answers with an error or cannot be reached.
"""
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def main() -> int:
    url, artifact = sys.argv[1].rstrip("/"), Path(sys.argv[2])
    q = {"filename": artifact.name, "name": artifact.stem}
    if "--ghidra" in sys.argv:
        q["ghidra"] = sys.argv[sys.argv.index("--ghidra") + 1]
    req = urllib.request.Request(f"{url}/scan?{urllib.parse.urlencode(q)}", data=artifact.read_bytes(), method="POST",
                                 headers={"Content-Type": "application/octet-stream"})
    token = os.environ.get("BIN_ANALYZER_TOKEN", "")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=float(os.environ.get("BIN_ANALYZER_CLIENT_TIMEOUT", "7200"))) as r:
            body = r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        sys.stderr.write(f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:500]}\n")
        return 1
    except OSError as e:
        sys.stderr.write(f"cannot reach {url}: {e}\n")
        return 1
    sys.stdout.write(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
