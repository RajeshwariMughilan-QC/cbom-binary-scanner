#!/usr/bin/env python3
"""usage: yara_scan.py <rules> <file>  -> JSON list of distinct matched rule names on stdout"""
import json
import sys

import yara

rules = yara.compile(filepath=sys.argv[1])
matches = rules.match(sys.argv[2], timeout=60)
print(json.dumps(sorted({m.rule for m in matches})))
