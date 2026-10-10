#!/bin/bash
cd /mnt/e/QClairVoyance/binary_analyzer/crypto-bench
echo "=== go-hello $(date +%T)"; BGO_ONLY=hello python3 -u generators/go/gen_go.py 2>&1 | tail -5 | cut -c1-250
echo "=== batch6 done $(date +%T)"
