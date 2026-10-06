"""Report generation module producing index.html and summary.md according to §10."""

from pathlib import Path
from typing import Any, Dict, List, Optional
from .metrics import BenchmarkMetrics


def generate_report(
    metrics_by_tool: Dict[str, Dict[str, BenchmarkMetrics]],
    output_dir: Path,
    hard_cases: Optional[List[Dict[str, Any]]] = None,
    decoy_summary: Optional[List[Dict[str, Any]]] = None,
    holdout_comparison: Optional[Dict[str, Any]] = None,
) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_path = output_dir / "summary.md"
    html_path = output_dir / "index.html"

    # 1. Generate summary.md
    md_lines: List[str] = [
        "# Cryptography Detection Benchmark — Evaluation Report",
        "",
        "## 1. Tool Coverage Matrix (§8.3 Fairness Rule)",
        "",
        "| Tool | Category | Coverage % | Processed | Total | Errors | Timeouts |",
        "|---|---|---|---|---|---|---|",
    ]

    for tool_name, cats in metrics_by_tool.items():
        for cat_name, m in cats.items():
            md_lines.append(
                f"| `{tool_name}` | {cat_name} | {m.coverage_pct}% | {m.processed_inputs} | {m.total_inputs} | {m.error_inputs} | {m.timeout_inputs} |"
            )

    md_lines.extend(
        [
            "",
            "## 2. Hierarchical Performance (§8.1 & §8.2)",
            "",
            "| Tool | Category | Family F1 (P/R) | Algorithm F1 (P/R) | Parameters F1 (P/R) | Usage Acc % | Decoy Hits |",
            "|---|---|---|---|---|---|---|",
        ]
    )

    for tool_name, cats in metrics_by_tool.items():
        for cat_name, m in cats.items():
            fam = f"{m.family.f1} ({m.family.precision}/{m.family.recall})"
            alg = f"{m.algorithm.f1} ({m.algorithm.precision}/{m.algorithm.recall})"
            param = f"{m.parameters.f1} ({m.parameters.precision}/{m.parameters.recall})"
            md_lines.append(
                f"| `{tool_name}` | {cat_name} | {fam} | {alg} | {param} | {m.usage_accuracy_pct}% | {m.decoy_hits} |"
            )

    md_lines.extend(
        [
            "",
            "## 3. Decoys & False Positives (§5.12)",
            "",
            "| Tool | Category | Decoy Hits (False Flags on Negatives) | Status |",
            "|---|---|---|---|",
        ]
    )
    for tool_name, cats in metrics_by_tool.items():
        for cat_name, m in cats.items():
            status = "PASS (0 decoys hit)" if m.decoy_hits == 0 else f"FLAGGED ({m.decoy_hits} decoys triggered)"
            md_lines.append(f"| `{tool_name}` | {cat_name} | {m.decoy_hits} | {status} |")

    with open(summary_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md_lines) + "\n")

    # 2. Generate HTML Report
    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Cryptography Detection Benchmark Results</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; margin: 2rem; background: #0f172a; color: #f8fafc; }}
    h1, h2 {{ color: #38bdf8; }}
    table {{ border-collapse: collapse; width: 100%; margin-bottom: 2rem; background: #1e293b; border-radius: 8px; overflow: hidden; }}
    th, td {{ padding: 12px 16px; text-align: left; border-bottom: 1px solid #334155; }}
    th {{ background: #0ea5e9; color: #ffffff; font-weight: 600; }}
    tr:hover {{ background: #334155; }}
    .badge {{ display: inline-block; padding: 4px 8px; border-radius: 4px; font-size: 0.85em; font-weight: 600; }}
    .badge-pass {{ background: #10b981; color: white; }}
    .badge-warn {{ background: #f59e0b; color: white; }}
  </style>
</head>
<body>
  <h1>Cryptography Detection Benchmark Report</h1>
  <p>Standardized, tool-neutral benchmark evaluation across compilation, obfuscation, and input types.</p>
  
  <h2>1. Tool Coverage Matrix</h2>
  <table>
    <thead>
      <tr><th>Tool</th><th>Category</th><th>Coverage</th><th>Processed / Total</th><th>Errors</th></tr>
    </thead>
    <tbody>
"""
    for tool_name, cats in metrics_by_tool.items():
        for cat_name, m in cats.items():
            html_content += f"""      <tr>
        <td><strong>{tool_name}</strong></td>
        <td>{cat_name}</td>
        <td>{m.coverage_pct}%</td>
        <td>{m.processed_inputs} / {m.total_inputs}</td>
        <td>{m.error_inputs}</td>
      </tr>
"""

    html_content += """    </tbody>
  </table>

  <h2>2. Performance at Hierarchical Levels</h2>
  <table>
    <thead>
      <tr><th>Tool</th><th>Category</th><th>Family F1</th><th>Algorithm F1</th><th>Parameters F1</th><th>Decoy Hits</th></tr>
    </thead>
    <tbody>
"""
    for tool_name, cats in metrics_by_tool.items():
        for cat_name, m in cats.items():
            badge_class = "badge-pass" if m.decoy_hits == 0 else "badge-warn"
            html_content += f"""      <tr>
        <td>{tool_name}</td>
        <td>{cat_name}</td>
        <td>{m.family.f1}</td>
        <td>{m.algorithm.f1}</td>
        <td>{m.parameters.f1}</td>
        <td><span class="badge {badge_class}">{m.decoy_hits}</span></td>
      </tr>
"""
    html_content += """    </tbody>
  </table>
</body>
</html>
"""
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(html_content)

    return {"summary_md": summary_path, "index_html": html_path}
