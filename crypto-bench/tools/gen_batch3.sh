#!/bin/bash
while pgrep -f gen_batch2.sh >/dev/null; do sleep 15; done
cd /mnt/e/QClairVoyance/binary_analyzer/crypto-bench
echo "=== go $(date +%T)"; python3 -u generators/go/gen_go.py 2>&1 | tail -30 | cut -c1-300
echo "=== rust $(date +%T)"; python3 -u generators/rust/gen_rust.py 2>&1 | tail -30 | cut -c1-300
echo "=== windows-pe $(date +%T)"; python3 -u generators/windows/gen_pe.py 2>&1 | tail -3
echo "=== batch3 done $(date +%T)"
