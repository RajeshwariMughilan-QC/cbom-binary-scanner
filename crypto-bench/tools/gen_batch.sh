#!/bin/bash
# runs several generators sequentially inside WSL: gen_batch.sh step1 step2 ...
cd /mnt/e/QClairVoyance/binary_analyzer/crypto-bench
for s in "$@"; do
  echo "=== $s $(date +%T)"
  case $s in
    go) python3 generators/go/gen_go.py;;
    rust) python3 generators/rust/gen_rust.py;;
    jvm) python3 generators/jvm/gen_jvm.py;;
    python) python3 generators/python/gen_python.py;;
    adversarial) python3 generators/adversarial/gen_adversarial.py;;
    archives) python3 generators/archives/gen_archives.py;;
    android) python3 generators/android/gen_android.py;;
    windows-pe) python3 generators/windows/gen_pe.py;;
  esac
  echo "=== $s done $(date +%T)"
done
