#!/usr/bin/env python3
"""Layer 4 grid (GAPS.md step 11). Runs in WSL (dpkg-deb, rpmbuild, genisoimage).

3 base artifacts -- a JAR, an ELF and a Python script, each a public-split benchmark input with its own answer key --
x 8 packagings: zip, tar.gz, .deb, .rpm, ISO 9660, docker-save image, nested 2 deep (zip in tar.gz), nested 3 deep
(tar.gz in zip in tar.gz).  Plus a Spring Boot style JAR (the JAR under BOOT-INF/lib) and the chain
JAR -> WAR (WEB-INF/lib) -> EAR -> tar.gz -> docker-save image.  The expectation of every package is the union of its
components' answer keys (as gen_archives.py), with the component's file name in the evidence.  Component groups are
added to archive_component_groups.json so finalize.py keeps them in the public split (no holdout leaks).
"""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, VOCAB, INPUTS  # noqa: E402

ROOT = HERE.parent.parent
GT_PUBLIC = ROOT / "ground_truth" / "public"
W = Path(os.environ.get("BGRIDGEN", "/root/bgrid"))
EPOCH = 1700000000


def load_public():
    out = {}
    for f in GT_PUBLIC.glob("*.json"):
        d = json.loads(f.read_text(encoding="utf-8"))
        out[d["input_id"]] = d
    return out


GT = load_public()


def pick(prefix, suffix="", exclude=()):
    ids = sorted(i for i in GT if i.startswith(prefix) and i.endswith(suffix) and not any(e in i for e in exclude) and GT[i]["findings"] and (INPUTS / i).exists())
    if not ids:
        raise RuntimeError(f"no public component for {prefix}*{suffix}")
    return ids[0]


BASES = {"jar": pick("jvm/libs/jar/"), "elf": pick("native/libapps/botan-3.6.1/", ".dyn.unstripped"), "py": pick("python/libs/", ".py")}


def union(ids):
    findings, seen, cats, libs, also, mnr = [], set(), set(), [], set(), set()
    for i in ids:
        r = GT[i]
        for f in r["findings"]:
            key = (f["algorithm"], json.dumps(f.get("params", {}), sort_keys=True), f["usage"])
            if key in seen:
                continue
            seen.add(key)
            nf = {k: v for k, v in f.items() if k not in ("source_location",)}
            nf["evidence"] = f"file {Path(i).name} inside the archive: {f['evidence']}"[:400]
            findings.append(nf)
        cats.update(r["categories"])
        libs += [l for l in r["libraries"] if l not in libs]
        also.update(r.get("also_present", []))
        mnr.update(r["must_not_report"])
    fam = {VOCAB.resolve(f["algorithm"])[0].algorithm for f in findings}
    mnr = sorted(m for m in mnr if not (VOCAB.resolve(m) and VOCAB.resolve(m)[0].algorithm in fam))
    return findings, sorted(cats | {"containers"}), libs, sorted(also), mnr


def zip_bytes(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for n, data in sorted(files.items()):
            zi = zipfile.ZipInfo(n, date_time=(2023, 11, 14, 22, 13, 20))
            zi.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(zi, data)
    return b.getvalue()


def tar_bytes(files, gz=True):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz" if gz else "w", format=tarfile.GNU_FORMAT) as t:
        for n, data in sorted(files.items()):
            ti = tarfile.TarInfo(n)
            ti.size, ti.mtime, ti.mode = len(data), EPOCH, 0o755
            t.addfile(ti, io.BytesIO(data))
    return b.getvalue()


def docker_save(files):
    layer = tar_bytes({f"app/{n}": d for n, d in files.items()}, gz=False)
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}, "config": {"Entrypoint": ["/app/run"]}}).encode()
    return tar_bytes({"manifest.json": json.dumps([{"Config": "config.json", "RepoTags": ["bench/grid:1"], "Layers": ["layer0/layer.tar"]}]).encode(),
                      "config.json": cfg, "layer0/layer.tar": layer}, gz=False)


def sh(cmd, cwd=None):
    r = subprocess.run(["bash", "-c", cmd], cwd=cwd, capture_output=True, text=True, env=dict(os.environ, SOURCE_DATE_EPOCH=str(EPOCH)))
    if r.returncode:
        raise RuntimeError(f"failed: {cmd}\n{r.stdout[-1500:]}\n{r.stderr[-1500:]}")
    return r


def deb(name, files):
    d = W / f"deb_{name}"
    (d / "DEBIAN").mkdir(parents=True)
    (d / "DEBIAN" / "control").write_text(f"Package: bench-{name.replace('_', '-')}\nVersion: 1.0\nArchitecture: amd64\nMaintainer: bench <bench@example.org>\nDescription: crypto-bench grid package\n")
    for n, data in files.items():
        p = d / "opt" / "bench" / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    sh(f"dpkg-deb --root-owner-group -Zxz --build {d} {W / (name + '.deb')} > /dev/null")
    return (W / f"{name}.deb").read_bytes()


def rpm(name, files):
    top = W / f"rpm_{name}"
    for s in ("SOURCES", "SPECS", "BUILD", "RPMS", "SRPMS", "BUILDROOT"):
        (top / s).mkdir(parents=True)
    for n, data in files.items():
        (top / "SOURCES" / n).write_bytes(data)
    inst = "".join(f"install -D -m 755 %{{_sourcedir}}/{n} %{{buildroot}}/opt/bench/{n}\n" for n in files)
    (top / "SPECS" / "b.spec").write_text(f"Name: bench-{name.replace('_', '-')}\nVersion: 1.0\nRelease: 1\nSummary: crypto-bench grid package\nLicense: MIT\nBuildArch: x86_64\n"
                                          f"%description\ncrypto-bench\n%install\n{inst}%files\n" + "".join(f"/opt/bench/{n}\n" for n in files)
                                          + "%define __os_install_post %{nil}\n%define debug_package %{nil}\n")
    sh(f"rpmbuild --define '_topdir {top}' --define '_binary_payload w9.gzdio' -bb {top / 'SPECS' / 'b.spec'} > /dev/null 2>&1")
    return next((top / "RPMS").rglob("*.rpm")).read_bytes()


def iso(name, files):
    d = W / f"iso_{name}"
    for n, data in files.items():
        (d / n).parent.mkdir(parents=True, exist_ok=True)
        (d / n).write_bytes(data)
    sh(f"genisoimage -quiet -R -J -V BENCH -o {W / (name + '.iso')} {d}")
    return (W / f"{name}.iso").read_bytes()


def main():
    shutil.rmtree(W, ignore_errors=True)
    W.mkdir(parents=True)
    em = Emitter("archives_grid")

    def emit(iid, data, comps, kind, desc, tags):
        findings, cats, libs, also, mnr = union(comps)
        p = W / iid.replace("/", "__")
        p.write_bytes(data)
        em.emit(iid, p, type="container", group=f"grid/{kind}/{Path(iid).stem}", categories=cats, findings=findings, libraries=libs, also_present=also, must_not_report=mnr,
                negative=False, tags=["archive", kind] + tags, licences=["union of component licences (see their manifest entries)"],
                derivation=f"{desc}. Built by generators/archives/gen_archives_grid.py around {', '.join(Path(c).name for c in comps)}; expectation is the union of the components' answer keys.",
                recipe=f"generators/archives/gen_archives_grid.py ({kind})", reproducible=kind not in ("deb", "rpm", "iso"),
                repro_note="" if kind not in ("deb", "rpm", "iso") else "package/image headers carry build metadata")

    for base, cid in BASES.items():
        data, fname = (INPUTS / cid).read_bytes(), Path(cid).name.replace("+", "_")
        one = {fname: data}
        emit(f"containers/grid/{base}/{base}.zip", zip_bytes(one), [cid], "zip", f"zip holding the {base} input", ["zip", "compressed"])
        emit(f"containers/grid/{base}/{base}.tar.gz", tar_bytes(one), [cid], "tar.gz", f"gzip tar holding the {base} input", ["tar", "gzip", "compressed"])
        emit(f"containers/grid/{base}/{base}.deb", deb(f"grid_{base}", one), [cid], "deb", f"Debian package installing the {base} input in /opt/bench", ["deb", "package"])
        emit(f"containers/grid/{base}/{base}.rpm", rpm(f"grid_{base}", one), [cid], "rpm", f"RPM package installing the {base} input in /opt/bench", ["rpm", "package"])
        emit(f"containers/grid/{base}/{base}.iso", iso(f"grid_{base}", one), [cid], "iso", f"ISO 9660 image (Rock Ridge + Joliet) holding the {base} input", ["iso", "filesystem-image"])
        emit(f"containers/grid/{base}/{base}.docker.tar", docker_save(one), [cid], "docker-save", f"docker-save image whose single layer holds the {base} input in /app", ["docker", "docker-save", "single-layer"])
        emit(f"containers/grid/{base}/{base}.nested2.tar.gz", tar_bytes({"inner.zip": zip_bytes(one)}), [cid], "nested", f"the {base} input in a zip inside a tar.gz (2 deep)", ["nested", "depth-2"])
        emit(f"containers/grid/{base}/{base}.nested3.tar.gz", tar_bytes({"middle.zip": zip_bytes({"inner.tar.gz": tar_bytes(one)})}), [cid], "nested",
             f"the {base} input in a tar.gz inside a zip inside a tar.gz (3 deep)", ["nested", "depth-3"])
    jar_id = BASES["jar"]
    jar = (INPUTS / jar_id).read_bytes()
    jname = Path(jar_id).name.replace("+", "_")
    boot = zip_bytes({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\r\nMain-Class: org.springframework.boot.loader.launch.JarLauncher\r\nStart-Class: BenchApp\r\n\r\n",
                      f"BOOT-INF/lib/{jname}": jar, "BOOT-INF/classpath.idx": f'- "BOOT-INF/lib/{jname}"\n'.encode()})
    emit("containers/grid/jar/springboot.jar", boot, [jar_id], "springboot", "Spring Boot style executable JAR with the input JAR nested under BOOT-INF/lib", ["jar-in-jar", "nested", "depth-2"])
    war = zip_bytes({"WEB-INF/web.xml": b"<web-app/>\n", f"WEB-INF/lib/{jname}": jar})
    emit("containers/grid/jar/app.war", war, [jar_id], "war", "WAR with the input JAR in WEB-INF/lib", ["war", "nested", "depth-2"])
    ear = zip_bytes({"META-INF/application.xml": b"<application><module><web><web-uri>app.war</web-uri></web></module></application>\n", "app.war": war})
    emit("containers/grid/jar/app.ear", ear, [jar_id], "ear", "EAR holding the WAR that holds the input JAR (3 deep)", ["ear", "nested", "depth-3"])
    emit("containers/grid/jar/ear_chain.docker.tar", docker_save({"app.tar.gz": tar_bytes({"app.ear": ear})}), [jar_id], "docker-save",
         "docker-save image -> tar.gz -> EAR -> WAR -> JAR (5 deep)", ["docker", "nested", "depth-5"])
    em.flush()
    # keep the components in the public split for good (finalize.py reads this file)
    acg = ROOT / "ground_truth" / "archive_component_groups.json"
    groups = set(json.loads(acg.read_text(encoding="utf-8")))
    groups |= {GT[c]["group"] for c in BASES.values()}
    acg.write_text(json.dumps(sorted(groups), indent=1) + "\n", encoding="utf-8", newline="\n")
    print("emitted", len(em.ids), "grid inputs; components:", {k: Path(v).name for k, v in BASES.items()})


if __name__ == "__main__":
    main()
