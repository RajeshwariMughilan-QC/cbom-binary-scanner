"""Pick the linux amd64 archive of each repo's latest release; print `repo url`."""
import json, re, sys, urllib.request
repos = sys.argv[1:]
for r in repos:
    try:
        with urllib.request.urlopen(f"https://api.github.com/repos/{r}/releases/latest", timeout=30) as f:
            rel = json.load(f)
    except Exception as e:
        print(r, "ERROR", e); continue
    best = None
    for a in rel["assets"]:
        n = a["name"].lower()
        if not re.search(r"linux", n) or not re.search(r"amd64|x86_64|x64", n): continue
        if re.search(r"\.(sha\d*|sig|pem|asc|sbom|json|deb|rpm|apk|txt|cert|bundle|zst)$|sha256|checksum|sbom|fips|musl", n): continue
        score = (n.endswith((".tar.gz", ".tgz", ".zip")), -len(n))
        if best is None or score > best[0]: best = (score, a["browser_download_url"])
    print(r, rel.get("tag_name"), best[1] if best else "NONE")
