#!/bin/bash
while pgrep -f gen_batch3.sh >/dev/null; do sleep 15; done
cd /mnt/e/QClairVoyance/binary_analyzer/crypto-bench
echo "=== adversarial3 $(date +%T)"; python3 -u generators/adversarial/gen_adversarial.py 2>&1 | tail -12 | cut -c1-250
echo "=== batch4 done $(date +%T)"
