"""Excel view of the rows where bin-analyzer reports usage = called (CSV itself cannot carry colour).

    python tools/highlight_called.py [results/run_<id>]      (default: newest run)

Writes <run>/csv/usage_called.xlsx:
  files        every per-input CSV that has a `called` row, with counts and a link to the CSV
  called rows  every `called` row, highlighted, with the input id in front
  all rows     every row of those files; `called` rows highlighted, the rest left plain
"""
import csv
import sys
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

ROOT = Path(__file__).resolve().parents[1]
KEY_COLS = ["status", "expected_algorithm", "algorithm", "family", "key_size", "mode", "curve", "hash", "usage", "usage_basis",
            "api", "caller", "call_address", "call_parameters", "reached", "location", "symbol", "detected_by", "confidence"]
HL = PatternFill("solid", start_color="FFF2A8", end_color="FFF2A8")
BOLD = Font(bold=True)


def read(p):
    with p.open(encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


def header(ws, cols):
    ws.append(cols)
    for c in ws[1]:
        c.font = BOLD
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}1"


def main():
    run = Path(sys.argv[1]) if len(sys.argv) > 1 else max((ROOT / "results").glob("run_*"), key=lambda d: d.stat().st_mtime)
    csv_dir = run / "csv"
    wb = Workbook()
    files = wb.active
    files.title = "files"
    header(files, ["input_type", "input", "called rows", "all rows", "csv"])
    called = wb.create_sheet("called rows")
    header(called, ["input_type", "input"] + KEY_COLS)
    allrows = wb.create_sheet("all rows")
    all_cols = None
    n_files = n_called = 0
    for p in sorted(csv_dir.glob("inputs/*/*/bin-analyzer.csv")):
        rows = read(p)
        hits = [r for r in rows if r.get("usage") == "called"]
        if not hits:
            continue
        n_files += 1
        n_called += len(hits)
        typ, inp = p.parent.parent.name, p.parent.name
        files.append([typ, inp, len(hits), len(rows), str(p.relative_to(csv_dir))])
        cell = files.cell(row=files.max_row, column=5)
        cell.hyperlink = str(p)
        cell.style = "Hyperlink"
        for r in hits:
            called.append([typ, inp] + [r.get(c, "") for c in KEY_COLS])
            for c in called[called.max_row]:
                c.fill = HL
        if all_cols is None:
            all_cols = list(rows[0].keys())
            header(allrows, ["input_type", "input"] + all_cols)
        for r in rows:
            allrows.append([typ, inp] + [r.get(c, "") for c in all_cols])
            if r.get("usage") == "called":
                for c in allrows[allrows.max_row]:
                    c.fill = HL
    for ws, widths in ((files, [14, 70, 12, 10, 90]), (called, [14, 60] + [18] * len(KEY_COLS))):
        for i, w in enumerate(widths, 1):
            ws.column_dimensions[get_column_letter(i)].width = w
    out = csv_dir / "usage_called.xlsx"
    wb.save(out)
    print(f"{out}: {n_files} files with {n_called} `called` rows")


if __name__ == "__main__":
    main()
