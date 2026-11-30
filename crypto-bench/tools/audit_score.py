"""Error rate of the answer key from a filled-in blind audit sheet (DECISIONS D17), with 95% Wilson intervals.

    python tools/audit_score.py audit/v1/random_sample.csv

Item level: wrong / (correct + wrong) over the listed items ("unsure" is reported, not counted), plus missing items per input.
Input level: share of audited inputs with at least one wrong or missing item.
"""
import csv
import math
import sys


def wilson(k, n, z=1.96):
    if n == 0:
        return (None, None)
    p = k / n
    d = 1 + z * z / n
    c = p + z * z / (2 * n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return ((c - h) / d, (c + h) / d)


def main(path):
    rows = [r for r in csv.DictReader(open(path, encoding="utf-8")) if r.get("verdict_per_item", "").strip()]
    ok = wrong = unsure = missing = bad_inputs = 0
    for r in rows:
        v = [x.strip().lower() for x in r["verdict_per_item"].replace("|", ",").split(",") if x.strip()]
        m = [x for x in r.get("missing_items", "").replace("|", ",").split(",") if x.strip()]
        ok += v.count("correct")
        wrong += v.count("wrong")
        unsure += v.count("unsure")
        missing += len(m)
        bad_inputs += bool(v.count("wrong") or m)
    n_items = ok + wrong
    lo, hi = wilson(wrong, n_items)
    ilo, ihi = wilson(bad_inputs, len(rows))
    print(f"audited inputs {len(rows)}; items judged {n_items} (+{unsure} unsure); missing items found {missing}")
    if n_items:
        print(f"item error rate {wrong / n_items:.1%}  (95% CI {lo:.1%} - {hi:.1%})")
    if rows:
        print(f"inputs with an error or a missing item {bad_inputs / len(rows):.1%}  (95% CI {ilo:.1%} - {ihi:.1%})")


if __name__ == "__main__":
    main(sys.argv[1])
