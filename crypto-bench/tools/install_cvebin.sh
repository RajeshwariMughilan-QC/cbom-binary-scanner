#!/bin/bash
# Build a minimal cve-bin-tool database (version detection needs a DB file to exist; CVE matching itself is out of scope, spec section 1).
mkdir -p /root/.cache/cve-bin-tool
timeout 1500 /root/benchtools/venv/bin/cve-bin-tool -u now --disable-data-source NVD,OSV,GAD,EPSS,REDHAT --disable-version-check -q 2>&1 | tail -15
ls -la /root/.cache/cve-bin-tool
echo CVEBIN_DONE
