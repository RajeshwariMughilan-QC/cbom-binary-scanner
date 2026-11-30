"""Point every slide at one copy of each identical image (pptxgenjs writes one copy per slide).

Usage: python dedupe_media.py deck.pptx
"""
import hashlib, re, sys, zipfile, os, shutil

src = sys.argv[1]
tmp = src + ".tmp"
zin = zipfile.ZipFile(src)
names = zin.namelist()

first = {}   # hash -> kept media name
alias = {}   # dropped media name -> kept media name
for n in names:
    if n.startswith("ppt/media/"):
        h = hashlib.sha256(zin.read(n)).hexdigest()
        if h in first:
            alias[n] = first[h]
        else:
            first[h] = n

with zipfile.ZipFile(tmp, "w", zipfile.ZIP_DEFLATED) as zout:
    for n in names:
        if n in alias:
            continue
        data = zin.read(n)
        if n.endswith(".rels") and alias:
            text = data.decode("utf-8")
            for old, new in alias.items():
                text = text.replace("../media/" + old.split("/")[-1] + '"', "../media/" + new.split("/")[-1] + '"')
            data = text.encode("utf-8")
        zout.writestr(zin.getinfo(n), data)
zin.close()
shutil.move(tmp, src)
print(f"dropped {len(alias)} duplicate images; {os.path.getsize(src) / 1e6:.2f} MB")
