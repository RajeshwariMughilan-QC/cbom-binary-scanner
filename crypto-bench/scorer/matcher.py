"""Three-level matching of a tool's normalised output against ground truth (spec section 8.1).

Definitions (also written up in DECISIONS.md):

* Tool findings and expected findings are resolved through the vocabulary into Canon records
  (family / algorithm / params).  Findings whose name the vocabulary cannot resolve are *unmapped*:
  they are listed, counted, and excluded from precision (we cannot tell right from wrong) --
  the report shows the count next to every score.
* Both sides are de-duplicated: a tool that reports the same algorithm at 40 call sites is
  one finding.
* Level 1 (family) and level 2 (algorithm) compare *sets*.  Level 3 (parameters) matches items one-to-one
  with an augmenting-path bipartite matching, so no tool finding is credited twice.
* Hierarchical credit: a coarse tool finding ("AES") is correct at the family level.  At level 2 it is
  neither a hit nor a false positive (it did not commit to an algorithm), but the expected "AES-256" still
  counts as a miss.  The same applies at level 3 for a finding that names the right algorithm but omits
  a parameter the ground truth fixes.  A finding that names a *wrong* value is a false positive and a miss.
* A tool finding in `must_not_report` (or an algorithm the config explicitly disables) is a false positive
  AND a decoy hit; decoy hits are reported separately with weight 2 (`decoy_penalty`).
* `also_present` lists real contents that the ground truth does not score (for example the rest of a library
  linked in statically): matching findings are ignored, neither hit nor false positive.
* usage `non_security` can be scored in or out (`non_security='include'|'exclude'`).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .ground_truth import GroundTruthRecord
from .vocabulary import Canon, Vocabulary


@dataclass
class ToolFinding:
    """One finding as produced by an adapter.  `name` may be the tool's own spelling."""
    name: str
    params: Dict[str, Any] = field(default_factory=dict)
    usage: Optional[str] = None          # called | linked_only | non_security | config_enabled | config_disabled | None
    confidence: Optional[str] = None
    evidence: Optional[str] = None


@dataclass
class ToolOutput:
    findings: List[ToolFinding] = field(default_factory=list)
    libraries: List[Tuple[str, Optional[str]]] = field(default_factory=list)   # (name, version)
    weaknesses: List[str] = field(default_factory=list)
    protocols: List[Tuple[str, str]] = field(default_factory=list)             # (name, status)


@dataclass
class Item:
    canon: Canon
    usage: Optional[str] = None
    names: List[str] = field(default_factory=list)


@dataclass
class MatchResult:
    input_id: str
    tp_family: int = 0
    fp_family: int = 0
    fn_family: int = 0
    tp_algorithm: int = 0
    fp_algorithm: int = 0
    fn_algorithm: int = 0
    tp_params: int = 0
    fp_params: int = 0
    fn_params: int = 0
    decoy_hits: int = 0
    decoy_details: List[str] = field(default_factory=list)
    usage_correct: int = 0
    usage_reported: int = 0
    usage_total: int = 0
    param_correct: int = 0
    param_reported: int = 0
    unmapped: List[str] = field(default_factory=list)
    out_of_scope: List[str] = field(default_factory=list)   # "<class>: <name>" for unmapped names the adapter classes as not an algorithm (scoring.outcome_for)
    ignored: List[str] = field(default_factory=list)
    lib_expected: int = 0
    lib_name_ok: int = 0
    lib_version_ok: int = 0
    weak_tp: int = 0
    weak_fp: int = 0
    weak_fn: int = 0
    # drill-down
    expected: List[str] = field(default_factory=list)
    reported: List[str] = field(default_factory=list)
    missed: List[str] = field(default_factory=list)
    false_positives: List[str] = field(default_factory=list)

    @property
    def decoy_penalty(self) -> int:
        return 2 * self.decoy_hits


def _label(c: Canon) -> str:
    p = ",".join(f"{k}={v}" for k, v in c.params)
    return f"{c.algorithm}[{p}]" if p else c.algorithm


# components that a larger algorithm in the library necessarily contains (a curve under ECDSA, the Keccak permutation under SHA-3):
# when the library lists the larger algorithm in also_present, reporting the component is neutral, not a false positive.
IMPLIED_BY = {"Keccak": {"SHA-3"}, "EC-curve": {"ECDSA", "ECDH", "EdDSA", "XDH", "ECIES", "SM2"}}


class Matcher:
    def __init__(self, vocab: Vocabulary, non_security: str = "include"):
        assert non_security in ("include", "exclude")
        self.vocab = vocab
        self.non_security = non_security
        fams: Dict[str, bool] = {}
        for r in vocab.records.values():
            if r.get("kind", "crypto") == "crypto" and r["algorithm"] != r["family"]:
                fams[r["family"]] = True
        self._family_has_sublevels = fams

    # ---- helpers -------------------------------------------------------------------------------
    def _generic_l2(self, c: Canon) -> bool:
        """True when the canon names only a family although the family has finer algorithms."""
        return c.algorithm == c.family and self._family_has_sublevels.get(c.family, False)

    def _expand_tool(self, tf: Sequence[ToolFinding]) -> Tuple[List[Item], List[str]]:
        items: Dict[Tuple, Item] = {}
        unmapped: List[str] = []
        for f in tf:
            canons = self.vocab.resolve(f.name, f.params)
            if not canons:
                unmapped.append(f.name)
                continue
            for c in canons:
                if len(canons) > 1 and c is not canons[0] and f.params:
                    pass
                k = c.key()
                if k in items:
                    it = items[k]
                    if f.usage == "called" or it.usage is None:
                        it.usage = f.usage or it.usage
                    it.names.append(f.name)
                else:
                    items[k] = Item(c, f.usage, [f.name])
        return list(items.values()), sorted(set(unmapped))

    def _expected_items(self, gt: GroundTruthRecord) -> Tuple[List[Item], List[Item]]:
        exp: Dict[Tuple, Item] = {}
        soft_decoys: List[Item] = []
        for f in gt.findings:
            cs = self.vocab.resolve(f.algorithm, f.params)
            if not cs:
                raise ValueError(f"{gt.input_id}: ground-truth algorithm {f.algorithm!r} not in vocabulary")
            c = cs[0]
            if f.usage == "config_disabled":
                soft_decoys.append(Item(c, f.usage))
                continue
            if f.usage == "non_security" and self.non_security == "exclude":
                soft_decoys.append(Item(c, f.usage))   # ignored, see match()
                continue
            exp.setdefault(c.key(), Item(c, f.usage, [f.algorithm]))
        return list(exp.values()), soft_decoys

    @staticmethod
    def _l3_relation(t: Canon, e: Canon) -> str:
        """exact / coarse / conflict / none between a tool canon and an expected canon at level 3."""
        if t.algorithm != e.algorithm:
            return "none"
        tp, ep = t.pdict, e.pdict
        coarse = False
        for k, v in ep.items():
            if k not in tp:
                coarse = True
            elif tp[k] != v:
                return "conflict"
        return "coarse" if coarse else "exact"

    @staticmethod
    def _max_matching(n_left: int, adj: Dict[int, List[int]]) -> Dict[int, int]:
        match_r: Dict[int, int] = {}

        def try_k(u: int, seen: Set[int]) -> bool:
            for v in adj.get(u, []):
                if v in seen:
                    continue
                seen.add(v)
                if v not in match_r or try_k(match_r[v], seen):
                    match_r[v] = u
                    return True
            return False

        for u in range(n_left):
            try_k(u, set())
        return match_r

    # ---- main ----------------------------------------------------------------------------------
    def match(self, gt: GroundTruthRecord, out: ToolOutput) -> MatchResult:
        res = MatchResult(input_id=gt.input_id)
        tool, res.unmapped = self._expand_tool(out.findings)
        exp, soft = self._expected_items(gt)
        ignore_nonsec = [i for i in soft if i.usage == "non_security"]
        disabled = [i for i in soft if i.usage == "config_disabled"]
        res.expected = sorted(_label(e.canon) for e in exp)
        res.reported = sorted(_label(t.canon) for t in tool)

        # decoys: explicit must_not_report plus config-disabled algorithms
        decoys: List[Tuple[Canon, str]] = []
        for d in gt.must_not_report:
            cs = self.vocab.resolve(d)
            if cs:
                decoys.append((cs[0], d))
        decoys += [(i.canon, f"{_label(i.canon)} (disabled in config)") for i in disabled]

        also: List[Canon] = []
        for a in gt.also_present:
            cs = self.vocab.resolve(a)
            if cs:
                also.append(cs[0])

        def hits(canon_t: Canon, d: Canon) -> bool:
            if canon_t.algorithm == d.algorithm:
                return not d.params or all(canon_t.pdict.get(k) == v for k, v in d.params)
            return d.algorithm == d.family and canon_t.family == d.family   # family-level decoy ("AES" in a doc string)

        def is_also(t: Canon) -> bool:
            implied = IMPLIED_BY.get(t.id) or IMPLIED_BY.get(t.family)
            if implied and any(a.family in implied for a in also):
                return True
            for a in also:
                if t.algorithm == a.algorithm or (a.algorithm == a.family and t.family == a.family):
                    return True
                if t.algorithm == t.family and t.family == a.family:      # a family-level report ("Camellia") when the library lists any member of that family
                    return True
            return False

        def is_ignored_nonsec(t: Canon) -> bool:
            return any(t.algorithm == i.canon.algorithm for i in ignore_nonsec)

        # remove findings that are ignored rather than scored
        scored: List[Item] = []
        for t in tool:
            if any(hits(t.canon, d) for d, _ in decoys):
                scored.append(t)
                continue
            is_expected = any(t.canon.algorithm == e.canon.algorithm for e in exp)
            if not is_expected and (is_also(t.canon) or is_ignored_nonsec(t.canon)):
                res.ignored.append(_label(t.canon))
                continue
            scored.append(t)
        tool = scored

        # decoy hits
        decoy_items: Set[int] = set()
        for idx, t in enumerate(tool):
            for d, label in decoys:
                if hits(t.canon, d):
                    res.decoy_hits += 1
                    res.decoy_details.append(f"{_label(t.canon)} hit decoy '{label}'")
                    decoy_items.add(idx)
                    break

        # ---------------- level 1: family (sets) ----------------
        e_fam = {e.canon.family for e in exp}
        t_fam = {t.canon.family for i, t in enumerate(tool)}
        res.tp_family = len(e_fam & t_fam)
        res.fn_family = len(e_fam - t_fam)
        res.fp_family = len(t_fam - e_fam)

        # ---------------- level 2: algorithm (sets, coarse reports are neutral) ----------------
        e_alg = {e.canon.algorithm for e in exp}
        t_alg_all = {t.canon.algorithm for t in tool}
        coarse_alg = {t.canon.algorithm for t in tool if self._generic_l2(t.canon) and t.canon.family in e_fam}
        res.tp_algorithm = len(e_alg & t_alg_all)
        res.fn_algorithm = len(e_alg - t_alg_all)
        res.fp_algorithm = len(t_alg_all - e_alg - coarse_alg)

        # ---------------- level 3: parameters (bipartite) ----------------
        adj: Dict[int, List[int]] = {}
        for ti, t in enumerate(tool):
            adj[ti] = [ei for ei, e in enumerate(exp) if self._l3_relation(t.canon, e.canon) == "exact"]
        m = self._max_matching(len(tool), adj)          # expected idx -> tool idx
        matched_t = set(m.values())
        res.tp_params = len(m)
        res.fn_params = len(exp) - len(m)
        fp3 = 0
        for ti, t in enumerate(tool):
            if ti in matched_t:
                continue
            if self._generic_l2(t.canon) and t.canon.family in e_fam:
                continue            # family-level report ("AES"): correct but uncommitted, neutral at level 3
            rels = [self._l3_relation(t.canon, e.canon) for e in exp]
            if "coarse" in rels and "conflict" not in rels and "exact" not in rels:
                continue            # right algorithm, did not commit to the fixed parameters: neutral
            if "exact" in rels:
                continue            # duplicate of an already-credited expected finding with other extras: neutral
            fp3 += 1
            res.false_positives.append(_label(t.canon))
        res.fp_params = fp3
        res.missed = sorted(_label(exp[ei].canon) for ei in range(len(exp)) if ei not in m)

        # ---------------- parameter accuracy & usage accuracy ----------------
        for t in tool:
            for e in exp:
                if t.canon.algorithm != e.canon.algorithm:
                    continue
                tp_, ep_ = t.canon.pdict, e.canon.pdict
                for k, v in ep_.items():
                    if k in tp_:
                        res.param_reported += 1
                        if tp_[k] == v:
                            res.param_correct += 1
                if e.usage in ("called", "linked_only"):
                    res.usage_total += 1
                    if t.usage in ("called", "linked_only"):
                        res.usage_reported += 1
                        if t.usage == e.usage:
                            res.usage_correct += 1
                break

        # ---------------- libraries ----------------
        for lib in gt.libraries:
            res.lib_expected += 1
            for n, v in out.libraries:
                if n and n.lower().replace(" ", "") == lib["name"].lower().replace(" ", ""):
                    res.lib_name_ok += 1
                    if v and v.strip() == lib["version"].strip():
                        res.lib_version_ok += 1
                    break

        # ---------------- weaknesses ----------------
        e_w = {w["id"] for w in gt.weaknesses}
        t_w = set(out.weaknesses)
        res.weak_tp = len(e_w & t_w)
        res.weak_fn = len(e_w - t_w)
        res.weak_fp = len(t_w - e_w)
        return res
