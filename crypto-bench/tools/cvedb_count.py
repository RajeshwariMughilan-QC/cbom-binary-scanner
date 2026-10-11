import sqlite3
try:
    n = sqlite3.connect("/root/.cache/cve-bin-tool/cve.db").execute("select count(*) from cve_severity").fetchone()[0]
except Exception:
    n = -1
print("ENTRIES", n)
