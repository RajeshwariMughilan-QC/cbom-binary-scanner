#!/bin/bash
while pgrep -f gen_batch4.sh >/dev/null; do sleep 15; done
cd /mnt/e/QClairVoyance/binary_analyzer/crypto-bench
echo "=== python3 $(date +%T)"; python3 -u generators/python/gen_python.py 2>&1 | tail -10 | cut -c1-250
echo "=== batch5 done $(date +%T)"
