"""CLI Benchmark Orchestrator for make targets: build, verify, run, score, report."""

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Dict, List

from scorer.vocabulary import Vocabulary
from scorer.ground_truth import load_ground_truth
from scorer.matcher import Matcher, ToolFindingItem
from scorer.metrics import calculate_metrics, BenchmarkMetrics
from scorer.report import generate_report
from adapters.cbom_scan import CbomScanAdapter
from adapters.capa import CapaAdapter
from adapters.yara_findcrypt import YaraFindcryptAdapter
from adapters.signsrch import SignsrchAdapter
from generators.generate_all import BenchmarkGenerator


def get_base_dir() -> Path:
    return Path(__file__).resolve().parent


def cmd_build(base_dir: Path):
    print("Executing 'build': Generating suite inputs, ground truth, and manifest.json...")
    gen = BenchmarkGenerator(base_dir)
    gen.build_suite()
    print("Build complete.")


def cmd_verify(base_dir: Path):
    print("Executing 'verify': Verifying input hashes against manifest.json...")
    manifest_path = base_dir / "manifest.json"
    if not manifest_path.exists():
        print("Error: manifest.json does not exist. Run 'make build' first.")
        sys.exit(1)

    with open(manifest_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    inputs = data.get("inputs", [])
    mismatches = []
    checked = 0

    for item in inputs:
        rel_path = item["path"]
        split = item["split"]
        expected_hash = item["sha256"]

        target_dir = base_dir / "holdout" if split == "holdout" else base_dir / "inputs"
        target_file = target_dir / rel_path

        if not target_file.exists():
            mismatches.append(f"Missing file: {target_file}")
            continue

        actual_hash = hashlib.sha256(target_file.read_bytes()).hexdigest()
        if actual_hash != expected_hash:
            mismatches.append(
                f"Hash mismatch for {rel_path}: expected {expected_hash}, got {actual_hash}"
            )
        checked += 1

    if mismatches:
        print(f"FAILED: {len(mismatches)} discrepancies detected:")
        for m in mismatches:
            print("  -", m)
        sys.exit(1)
    else:
        print(f"VERIFY PASSED: All {checked} inputs match manifest hashes perfectly bit-for-bit.")


def cmd_run(base_dir: Path, tools_arg: str = "all"):
    print(f"Executing 'run' with TOOLS={tools_arg}...")
    run_id = f"run_{int(time.time())}"
    results_dir = base_dir / "results" / run_id
    results_dir.mkdir(parents=True, exist_ok=True)

    adapters = [
        CbomScanAdapter(),
        CapaAdapter(),
        YaraFindcryptAdapter(),
        SignsrchAdapter(),
    ]
    if tools_arg != "all":
        selected_names = [t.strip().lower() for t in tools_arg.split(",")]
        adapters = [a for a in adapters if a.name.lower() in selected_names]

    # Collect ground truth inputs (public only for regular runs)
    public_gt_dir = base_dir / "ground_truth" / "public"
    gt_files = list(public_gt_dir.glob("*.json"))

    print(f"Running {len(adapters)} tools against {len(gt_files)} benchmark inputs...")

    vocab = Vocabulary(
        algorithms_path=base_dir / "vocabulary" / "algorithms.yaml",
        categories_path=base_dir / "vocabulary" / "categories.yaml",
    )

    matcher = Matcher(vocab)
    metrics_by_tool: Dict[str, Dict[str, BenchmarkMetrics]] = {}

    for adapter in adapters:
        tool_results_dir = results_dir / adapter.name
        tool_results_dir.mkdir(parents=True, exist_ok=True)
        match_results = []

        for gt_file in gt_files:
            gt_record = load_ground_truth(gt_file)
            input_file = base_dir / "inputs" / gt_record.input_id

            # Execute adapter
            raw_res = adapter.run(input_file, base_dir)
            findings = adapter.normalise(raw_res, vocab)

            # Match against ground truth
            m_res = matcher.match(gt_record, findings)
            match_results.append(m_res)

        tool_metrics = calculate_metrics(
            tool_name=adapter.name,
            category=adapter.categories[0] if adapter.categories else "all",
            match_results=match_results,
            total_inputs=len(gt_files),
        )
        metrics_by_tool[adapter.name] = {tool_metrics.category: tool_metrics}

    # Store latest run metrics
    latest_metrics_file = base_dir / "results" / "latest_metrics.json"
    latest_metrics_file.parent.mkdir(parents=True, exist_ok=True)

    # Save summary
    report_res = generate_report(metrics_by_tool, base_dir / "report")
    print(f"Run complete. Summary written to {report_res['summary_md']}")


def cmd_score(base_dir: Path):
    print("Executing 'score' on benchmark results...")
    # Trigger scoring on public suite
    cmd_run(base_dir, tools_arg="all")


def cmd_report(base_dir: Path):
    print("Executing 'report'...")
    cmd_run(base_dir, tools_arg="all")
    print("Report generated in report/index.html and report/summary.md")


def main():
    parser = argparse.ArgumentParser(description="Crypto Benchmark CLI Runner")
    parser.add_argument(
        "action",
        choices=["build", "verify", "run", "score", "report", "all"],
        help="Make action target",
    )
    parser.add_argument("--tools", default="all", help="Tools to execute (default: all)")

    args = parser.parse_args()
    base_dir = get_base_dir()

    if args.action == "build":
        cmd_build(base_dir)
    elif args.action == "verify":
        cmd_verify(base_dir)
    elif args.action == "run":
        cmd_run(base_dir, args.tools)
    elif args.action == "score":
        cmd_score(base_dir)
    elif args.action == "report":
        cmd_report(base_dir)
    elif args.action == "all":
        cmd_build(base_dir)
        cmd_verify(base_dir)
        cmd_run(base_dir, args.tools)
        cmd_score(base_dir)
        cmd_report(base_dir)


if __name__ == "__main__":
    main()
