"""Add the derived answer-key fields of ground_truth/schema.json to every answer file, in place.

Only facts that follow from what the generator already wrote; no scanner is consulted (DECISIONS D1):

    layers / hiding                 from the input's type, tags and build record (rules below)
    findings[].primitive            from the vocabulary record of the expected algorithm
    findings[].importance           from usage (called/config_enabled -> must_find, present/linked_only -> should_find,
                                    non_security -> not_scored, config_disabled -> must_not_find)
    findings[].source_location      parsed from the evidence string when it names a source line

Idempotent; run after every generator run (generators/finalize.py calls it) or by hand:

    python tools/annotate_answer_key.py [--check]      # --check: report files that would change, write nothing
"""
import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scorer.vocabulary import Vocabulary  # noqa: E402

APP_TYPES = {"small-app", "jvm", "android", "dotnet", "python", "go", "rust", "native-pe", "native-elf", "native-macho",
             "javascript", "php", "ruby", "adversarial"}
NATIVE_BUILD_TYPES = {"small-app", "native-elf", "native-pe", "native-macho", "go", "rust", "adversarial"}
CERT_TYPES = {"cert", "key", "keystore", "config"}

# tag -> hiding technique.  T6 from a plain strip is a build variant (layer 3); obfuscators make it a layer-2 input.
TAG_HIDING = {
    "hard:method": "T2-wrapper", "hard:lambda": "T2-wrapper", "hard:field": "T2-wrapper", "hard:constant": "T2-wrapper",
    "hard:properties": "T3-runtime-name",
    "hard:reflection": "T4-reflection-dynamic-load",
    "hard:concat": "T5-encrypted-strings", "hard:stringbuilder": "T5-encrypted-strings", "hard:ternary": "T5-encrypted-strings",
    "constants-xor": "T5-encrypted-strings", "xor-encoded": "T5-encrypted-strings",
    "stripped": "T6-names-stripped", "proguard": "T6-names-stripped", "obfuscated": "T6-names-stripped", "r8-shrunk": "T6-names-stripped",
    "control-flow-flattening": "T6-names-stripped",
    "custom-implementation": "T7-hand-written",
    "upx": "T8-packed-frozen", "packed": "T8-packed-frozen", "pyinstaller": "T8-packed-frozen", "nuitka": "T8-packed-frozen",
    "packed-bundle": "T8-packed-frozen", "fatjar": "T8-packed-frozen", "singlefile": "T8-packed-frozen",
    "pyc": "T9-compiled-only",
    "jni-native-lib": "T10-cross-language",
    # generic tags used by the script-language generators (JS, PHP, Ruby)
    "wrapper": "T2-wrapper", "runtime-config": "T3-runtime-name", "dynamic-load": "T4-reflection-dynamic-load",
    "encoded-strings": "T5-encrypted-strings", "bundled": "T8-packed-frozen", "asar": "T8-packed-frozen", "sea": "T8-packed-frozen",
    "bun-compile": "T8-packed-frozen", "deno-compile": "T8-packed-frozen", "phar": "T8-packed-frozen", "gem": "T8-packed-frozen",
    "compiled-from-typescript": "T9-compiled-only",
    "static-link": "T11-static-link", "static-archive": "T11-static-link",
}
OBFUSCATOR_TAGS = {"proguard", "obfuscated", "r8-shrunk", "control-flow-flattening"}   # T6 by a tool: a layer-2 input
BUILD_ONLY = {"T1-plain", "T6-names-stripped", "T11-static-link"}

IMPORTANCE = {"called": "must_find", "config_enabled": "must_find", "present": "should_find", "linked_only": "should_find",
              "non_security": "not_scored", "config_disabled": "must_not_find"}

SRC_FILE_LINE = re.compile(r"^(?P<file>[\w./\\-]+\.\w+):(?P<line>\d+): (?P<code>.*)$")
SRC_GENERATED = re.compile(r"^(?:file (?P<member>.+?) inside the archive: )?(?:generated )?source line (?P<line>\d+): (?P<code>.*)$")


def hiding_for(gt):
    if gt.get("negative") or gt["type"] not in APP_TYPES:
        return []
    tags = set(gt.get("tags", []))
    h = {TAG_HIDING[t] for t in tags if t in TAG_HIDING}
    if gt.get("stripped") is True:
        h.add("T6-names-stripped")
    if not h - BUILD_ONLY:
        h.add("T1-plain")               # crypto in plain view (a strip or static link alone is a build variant)
    if len(h - BUILD_ONLY) >= 2:
        h.add("T12-stacked")
    return sorted(h)


def layers_for(gt, hiding):
    t = gt["type"]
    tags = set(gt.get("tags", []))
    if t == "realworld":
        return ["L7-real-world"]
    if gt.get("negative") or t == "negative":
        return ["L6-negatives"]
    out = set()
    if tags & {"no-crypto", "documentation-strings", "crc-table"}:
        out.add("L6-negatives")       # e.g. an APK whose code has no crypto: only its signature is expected
    if t == "container":
        out.add("L4-containers")
    if t in CERT_TYPES:
        out.add("L5-certs-keys-configs")
    if t in APP_TYPES:
        if (set(hiding) - BUILD_ONLY) or (tags & OBFUSCATOR_TAGS):
            out.add("L2-hiding")
        else:
            out.add("L1-libraries")
        if t in NATIVE_BUILD_TYPES:
            out.add("L3-native-builds")
    return sorted(out) or ["L1-libraries"]


def source_location(evidence):
    m = SRC_FILE_LINE.match(evidence)
    if m:
        return {"file": m["file"], "line": int(m["line"]), "code": m["code"]}
    m = SRC_GENERATED.match(evidence)
    if m:
        loc = {"file": "generated source", "line": int(m["line"]), "code": m["code"]}
        if m["member"]:
            loc["archive_member"] = m["member"]
        return loc
    return None


def annotate(gt, vocab):
    new = dict(gt)
    hid = hiding_for(gt)
    new["hiding"] = hid
    new["layers"] = layers_for(gt, hid)
    fs = []
    for f in gt["findings"]:
        f = dict(f)
        cs = vocab.resolve(f["algorithm"], f.get("params") or {})
        prim = vocab.records.get(cs[0].id, {}).get("primitive") if cs else None
        if prim:
            f["primitive"] = prim
        f["importance"] = IMPORTANCE[f["usage"]]
        loc = source_location(f["evidence"])
        if loc:
            f["source_location"] = loc
        fs.append(f)
    new["findings"] = fs
    return new


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--dir", default=str(ROOT / "ground_truth"), help="answer-key folder holding public/ and holdout/")
    a = ap.parse_args()
    vocab = Vocabulary()
    changed = 0
    for f in sorted(Path(a.dir).glob("*/*.json")):
        if f.parent.name not in ("public", "holdout"):
            continue
        gt = json.loads(f.read_text(encoding="utf-8"))
        new = annotate(gt, vocab)
        if new != gt:
            changed += 1
            if not a.check:
                f.write_bytes((json.dumps(new, indent=1, sort_keys=True) + "\n").encode("utf-8"))
    print(f"{changed} answer files {'would change' if a.check else 'updated'}")
    return 1 if (a.check and changed) else 0


if __name__ == "__main__":
    sys.exit(main())
