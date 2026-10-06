#!/bin/bash
cd /mnt/e/QClairVoyance/binary_analyzer/crypto-bench/generators/native
exec python3 libs.py build "$@" >> /root/libs_build.log 2>&1
