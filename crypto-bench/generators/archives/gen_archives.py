#!/usr/bin/env python3
"""Containers, packages and nested archives (spec 5.13), built by script without a container engine.

zip / tar / tar.gz / tar.xz / tar.zst, .deb (dpkg-deb), .rpm (rpmbuild, if present), Alpine-style .apk, .nupkg, wheel, npm tarball,
OCI image layouts (single and multi-layer, a file deleted by a whiteout in a later layer, distroless-style), docker-save style tar,
nested archives up to depth 5, SquashFS / ext4 firmware images and a raw blob with an embedded filesystem.

Ground truth is the union of the components' own ground truth (the components are generated inputs with their own derivations).
Components are taken only from groups that stay in the public split (they are recorded in archive_component_groups.json and
finalize.py never moves them to the holdout), so a public archive cannot leak the content of a holdout input.
Content deleted by a later layer is listed in must_not_report when no surviving file carries the same algorithm: the expectation is
the *merged* filesystem; a layer-by-layer scanner will report it and be scored for that (documented in DECISIONS)."""
import gzip
import hashlib
import io
import json
import lzma
import os
import shutil
import subprocess
import sys
import tarfile
import time
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from core import Emitter, F, INPUTS, ROOT, run, VOCAB  # noqa: E402

W = Path(os.environ.get("BARCH", "/root/barch"))
shutil.rmtree(W, ignore_errors=True)
W.mkdir(parents=True)
em = Emitter("archives")
EPOCH = 1700000000
GT_ALL = {}
for sp in ("public", "holdout"):
    for f in (ROOT / "ground_truth" / sp).glob("*.json"):
        r = json.loads(f.read_text(encoding="utf-8"))
        GT_ALL[r["input_id"]] = r
USED_GROUPS = set()


def comp(pattern, nth=0, exclude=()):
    musts = pattern.split("|")
    ids = sorted(i for i in GT_ALL if all(m in i for m in musts) and not any(e in i for e in exclude) and not i.startswith("containers/") and (INPUTS / i).exists())
    if len(ids) <= nth:
        return None
    return ids[nth]


def union(ids, extra_must_not=()):
    findings, seen, mnr, cats, libs, weaknesses, also = [], set(), set(), set(), [], [], set()
    for i in ids:
        r = GT_ALL[i]
        USED_GROUPS.add(r["group"])
        for f in r["findings"]:
            key = (f["algorithm"], json.dumps(f.get("params", {}), sort_keys=True), f["usage"])
            if key in seen:
                continue
            seen.add(key)
            nf = dict(f)
            nf["evidence"] = f"file {Path(i).name} inside the archive: {f['evidence']}"[:400]
            findings.append(nf)
        for d in r["must_not_report"]:
            mnr.add(d)
        cats.update(r["categories"])
        for l in r["libraries"]:
            if l not in libs:
                libs.append(l)
        for w in r.get("weaknesses", []):
            if w not in weaknesses:
                weaknesses.append(w)
        also.update(r.get("also_present", []))
    return findings, sorted(mnr), cats, libs, weaknesses, sorted(also)


def tar_bytes(files, mode="w", compress=None):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode, format=tarfile.GNU_FORMAT) as t:
        for name, data in sorted(files.items()):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mtime, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname = len(data), EPOCH, 0o755 if name.startswith("usr/bin") else 0o644, 0, 0, "", ""
            t.addfile(ti, io.BytesIO(data))
    raw = buf.getvalue()
    if compress == "gz":
        o = io.BytesIO()
        with gzip.GzipFile(fileobj=o, mode="wb", mtime=0) as g:
            g.write(raw)
        return o.getvalue()
    if compress == "xz":
        return lzma.compress(raw, preset=6)
    if compress == "zst":
        p = subprocess.run(["zstd", "-q", "-c", "-3", "--no-check"], input=raw, capture_output=True)
        return p.stdout
    return raw


def zip_bytes(files, level=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", level) as z:
        for name, data in sorted(files.items()):
            zi = zipfile.ZipInfo(name, date_time=(2023, 11, 14, 22, 13, 20))
            zi.compress_type = level
            zi.external_attr = 0o644 << 16
            z.writestr(zi, data)
    return buf.getvalue()


def emit(iid, data, ids, kind, desc, tags=(), extra_must_not=(), categories=(), reproducible=True, note="", filt=None):
    findings, mnr, cats, libs, weaknesses, also = union(ids)
    if filt:
        findings = [f for f in findings if filt(f)]
    cats = {c for c in cats if c in ("certs", "keystore", "config-tls", "config-ssh", "ssh-keys", "jvm-api", "python-api", "dotnet-api", "native-constants", "native-api", "native-symbols")}
    cats = (cats & {"certs", "keystore", "config-tls", "config-ssh", "ssh-keys"}) | set(categories)
    cats.add("containers")
    mnr = sorted(set(mnr) | set(extra_must_not))
    # keep must_not_report disjoint from findings
    fam = {VOCAB.resolve(f["algorithm"])[0].algorithm for f in findings if f["usage"] != "config_disabled"}
    mnr = [m for m in mnr if not (VOCAB.resolve(m) and VOCAB.resolve(m)[0].algorithm in fam)]
    p = W / (iid.replace("/", "__"))
    p.write_bytes(data)
    em.emit(iid, p, type="container", group=f"arch/{kind}/{Path(iid).stem}", categories=sorted(cats), findings=findings, libraries=libs, weaknesses=weaknesses, also_present=also, tags=["archive", kind] + list(tags),
            derivation=f"{desc}. Built by generators/archives/gen_archives.py from generated components {', '.join(Path(i).name for i in ids)}; expectation is the union of the components' own ground truth.",
            recipe=f"generators/archives/gen_archives.py ({kind})", must_not_report=mnr, negative=False, licences=["union of component licences (see their manifest entries)"], reproducible=reproducible, repro_note=note)


def read(i):
    return (INPUTS / i).read_bytes()


# ---- component selection (deterministic) -------------------------------------------------------
C = {
    "elf_a": comp("native/apps/libsodium-1.0.20/x86_64-gcc-O2/|static.unstripped", 3) or comp("native/apps/", 0),
    "elf_b": comp("native/apps/mbedtls-3.6.2/x86_64-gcc-O2/|static.unstripped", 2) or comp("native/apps/", 1),
    "elf_arm": comp("native/apps/libsodium-1.0.20/aarch64-gcc-O2/|static.unstripped", 0) or comp("native/apps/", 2),
    "elf_armv7": comp("native/apps/libsodium-1.0.20/armv7-gcc-O2/|static.unstripped", 1) or comp("native/apps/", 3),
    "cert_good": comp("certs/x509/pem/rsa2048_sha256"),
    "cert_weak": comp("certs/x509/pem/rsa1024_md5"),
    "nginx_weak": comp("configs/nginx/weak_tls10"),
    "nginx_strong": comp("configs/nginx/strong_tls12"),
    "sshd_weak": comp("configs/ssh/sshd_config.weak_cbc"),
    "sshd_strong": comp("configs/ssh/sshd_config.strong"),
    "jks": comp("keystores/jks/keytool_jks_rsa2048"),
    "p12": comp("keystores/pkcs12/rsa2048_modern"),
    "sshkey": comp("keys/ssh/ssh_ed25519255.pub"),
    "jar": comp("jvm/java17/", 0, (".class", ".war", "fat")),
    "pyscript": comp("python/script/", 0),
    "dll": comp("dotnet/net8.0/", 0),
    "go": comp("go/", 0, ("windows", "darwin")),
    "neg": comp("negatives/native/hello_world/", 0),
}
C = {k: v for k, v in C.items() if v}
print("components:", {k: Path(v).name for k, v in C.items()})


def ids(*names):
    return [C[n] for n in names if n in C]


# ---- plain archives ------------------------------------------------------------------------------
BUNDLE = ["elf_a", "cert_good", "cert_weak", "nginx_weak", "sshd_strong", "jks"]
files = {f"data/{Path(C[n]).name}": read(C[n]) for n in BUNDLE if n in C}
emit("containers/zip/bundle.zip", zip_bytes(files), ids(*BUNDLE), "zip", "Zip archive of a binary, certificates, configs and a keystore", ["zip", "compressed"])
emit("containers/tar/bundle.tar", tar_bytes(files), ids(*BUNDLE), "tar", "Uncompressed tar of the same members", ["tar", "uncompressed"], categories=["native-constants"])
emit("containers/tar/bundle.tar.gz", tar_bytes(files, compress="gz"), ids(*BUNDLE), "tar.gz", "gzip-compressed tar", ["tar", "gzip", "compressed"])
emit("containers/tar/bundle.tar.xz", tar_bytes(files, compress="xz"), ids(*BUNDLE), "tar.xz", "xz-compressed tar", ["tar", "xz", "compressed"])
z = tar_bytes(files, compress="zst")
if z:
    emit("containers/tar/bundle.tar.zst", z, ids(*BUNDLE), "tar.zst", "zstd-compressed tar", ["tar", "zstd", "compressed"])
files2 = {f"conf/{Path(C[n]).name}": read(C[n]) for n in ("nginx_strong", "sshd_strong", "cert_good", "p12", "sshkey") if n in C}
emit("containers/zip/strong_configs.zip", zip_bytes(files2), ids("nginx_strong", "sshd_strong", "cert_good", "p12", "sshkey"), "zip", "Zip of strong configurations and keys", ["zip", "strong"])

# ---- .deb / .rpm / .apk -------------------------------------------------------------------------------
for name, comps_ in {"app_weak": ["elf_a", "nginx_weak", "cert_weak"], "app_strong": ["elf_b", "nginx_strong", "cert_good", "sshd_strong"], "arm_app": ["elf_arm", "sshd_weak"]}.items():
    d = W / f"deb_{name}"
    shutil.rmtree(d, ignore_errors=True)
    (d / "DEBIAN").mkdir(parents=True)
    (d / "usr/bin").mkdir(parents=True)
    (d / "etc/benchapp").mkdir(parents=True)
    for n in comps_:
        i = C.get(n)
        if not i:
            continue
        tgt = d / ("usr/bin" if n.startswith("elf") else "etc/benchapp") / Path(i).name.replace("+", "_")
        tgt.write_bytes(read(i))
        tgt.chmod(0o755 if n.startswith("elf") else 0o644)
    arch = "arm64" if "arm" in name else "amd64"
    (d / "DEBIAN/control").write_text(f"Package: benchapp-{name.replace('_', '-')}\nVersion: 1.0\nArchitecture: {arch}\nMaintainer: bench <bench@example.org>\nDescription: crypto-bench synthetic package\n")
    out = W / f"{name}.deb"
    env = {**os.environ, "SOURCE_DATE_EPOCH": str(EPOCH)}
    r = subprocess.run(["dpkg-deb", "--root-owner-group", "-Zxz", "--build", str(d), str(out)], capture_output=True, text=True, env=env)
    if out.exists():
        emit(f"containers/deb/{name}.deb", out.read_bytes(), ids(*comps_), "deb", "Debian package built with dpkg-deb", ["deb", "package"], reproducible=False, note="dpkg-deb member timestamps follow SOURCE_DATE_EPOCH but compression is checked by verify")
    else:
        print("deb failed", r.stderr[-200:])
if shutil.which("rpmbuild"):
    for name, comps_ in {"rpm_weak": ["elf_a", "nginx_weak"], "rpm_strong": ["elf_b", "cert_good"]}.items():
        top = W / f"rpm_{name}"
        for sub in ("BUILD", "RPMS", "SOURCES", "SPECS", "SRPMS", "BUILDROOT"):
            (top / sub).mkdir(parents=True, exist_ok=True)
        flist = []
        for n in comps_:
            i = C.get(n)
            if i:
                (top / "SOURCES" / Path(i).name.replace("+", "_")).write_bytes(read(i))
                flist.append(Path(i).name.replace("+", "_"))
        spec = (f"Name: benchapp-{name}\nVersion: 1.0\nRelease: 1\nSummary: crypto-bench synthetic package\nLicense: MIT\nBuildArch: x86_64\n%description\nsynthetic\n%install\nmkdir -p %{{buildroot}}/opt/bench\n"
                + "".join(f"install -m 755 %{{_sourcedir}}/{f} %{{buildroot}}/opt/bench/{f}\n" for f in flist) + "%files\n" + "".join(f"/opt/bench/{f}\n" for f in flist) + "%define __os_install_post %{nil}\n%define debug_package %{nil}\n")
        (top / "SPECS/b.spec").write_text(spec)
        r = subprocess.run(["rpmbuild", "--define", f"_topdir {top}", "--define", "_binary_payload w9.gzdio", "-bb", str(top / "SPECS/b.spec")], capture_output=True, text=True)
        rp = list((top / "RPMS").rglob("*.rpm"))
        if rp:
            emit(f"containers/rpm/{name}.rpm", rp[0].read_bytes(), ids(*comps_), "rpm", "RPM package built with rpmbuild", ["rpm", "package"], reproducible=False, note="rpm header carries build host/time")
        else:
            print("rpm failed", r.stderr[-300:])
apk_files = {"usr/bin/" + Path(C["elf_a"]).name.replace("+", "_"): read(C["elf_a"]), "etc/benchapp/" + Path(C["nginx_strong"]).name: read(C["nginx_strong"])} if "elf_a" in C and "nginx_strong" in C else {}
if apk_files:
    apk_files[".PKGINFO"] = b"pkgname = benchapp\npkgver = 1.0-r0\narch = x86_64\nsize = 1\npkgdesc = crypto-bench synthetic package\n"
    emit("containers/apk/benchapp-1.0-r0.apk", tar_bytes(apk_files, compress="gz"), ids("elf_a", "nginx_strong"), "apk", "Alpine-style .apk (gzip tar with .PKGINFO; unsigned, synthetic - apk-tools signing is not reproduced)", ["apk", "package"])
# nupkg, wheel, npm
if "dll" in C:
    nuspec = '<?xml version="1.0"?><package><metadata><id>BenchApp</id><version>1.0.0</version><authors>bench</authors><description>synthetic</description></metadata></package>'
    emit("containers/nupkg/BenchApp.1.0.0.nupkg", zip_bytes({"BenchApp.nuspec": nuspec.encode(), "lib/net8.0/" + Path(C["dll"]).name: read(C["dll"]), "[Content_Types].xml": b'<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="nuspec" ContentType="application/octet"/><Default Extension="dll" ContentType="application/octet"/></Types>'}),
         ids("dll"), "nupkg", "NuGet package", ["nupkg", "package"])
if "pyscript" in C:
    emit("containers/wheel/benchapp-1.0-py3-none-any.whl", zip_bytes({"benchapp/__init__.py": read(C["pyscript"]), "benchapp-1.0.dist-info/METADATA": b"Metadata-Version: 2.1\nName: benchapp\nVersion: 1.0\n", "benchapp-1.0.dist-info/WHEEL": b"Wheel-Version: 1.0\nGenerator: crypto-bench\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}),
         ids("pyscript"), "wheel", "Python wheel", ["wheel", "package"])
js = ("const crypto = require('crypto');\nconst h = crypto.createHash('md5').update('x').digest('hex');\nconst c = crypto.createCipheriv('aes-256-gcm', Buffer.alloc(32), Buffer.alloc(12));\n"
      "const s = crypto.createSign('RSA-SHA256');\nconst r = crypto.randomBytes(16);\n")
npm_pkg = tar_bytes({"package/package.json": b'{"name":"benchapp","version":"1.0.0","main":"index.js"}', "package/index.js": js.encode()}, compress="gz")
findings_js = [F("MD5", "called", "package/index.js:2: crypto.createHash('md5')", "containers"), F("AES-256-GCM", "called", "package/index.js:3: createCipheriv('aes-256-gcm'", "containers"),
               F("RSA", "called", "package/index.js:4: createSign('RSA-SHA256')", "containers"), F("SHA-256", "called", "package/index.js:4: createSign('RSA-SHA256')", "containers"), F("OS-RNG", "called", "package/index.js:5: crypto.randomBytes(16)", "containers")]
p = W / "npm.tgz"
p.write_bytes(npm_pkg)
em.emit("containers/npm/benchapp-1.0.0.tgz", p, type="container", group="arch/npm/benchapp", categories=["containers"], findings=findings_js, tags=["archive", "npm", "package"],
        derivation="npm tarball whose index.js (written by the generator, lines cited) calls Node crypto with literal algorithm names.", recipe="generators/archives/gen_archives.py (npm)", licences=["generated"], reproducible=True)

# ---- OCI image layouts -----------------------------------------------------------------------------------
def sha(b):
    return hashlib.sha256(b).hexdigest()


def oci(layers, arch="amd64", whiteouts=None, name="img", docker_style=False):
    """layers: list of {path: bytes}; whiteouts: {layer_index: [paths deleted in that layer]}"""
    blobs, diff_ids, descs = {}, [], []
    for li, files_ in enumerate(layers):
        f = dict(files_)
        for dpath in (whiteouts or {}).get(li, []):
            d_, n_ = os.path.split(dpath)
            f[os.path.join(d_, ".wh." + n_)] = b""
        raw = tar_bytes(f)
        gz = tar_bytes(f, compress="gz")
        blobs[sha(gz)] = gz
        diff_ids.append("sha256:" + sha(raw))
        descs.append({"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": "sha256:" + sha(gz), "size": len(gz)})
    cfg = json.dumps({"architecture": arch, "os": "linux", "rootfs": {"type": "layers", "diff_ids": diff_ids}, "config": {"Cmd": ["/usr/bin/app"]}, "history": [{"created_by": f"layer {i}"} for i in range(len(layers))]}, sort_keys=True).encode()
    blobs[sha(cfg)] = cfg
    man = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": "sha256:" + sha(cfg), "size": len(cfg)}, "layers": descs}, sort_keys=True).encode()
    blobs[sha(man)] = man
    index = json.dumps({"schemaVersion": 2, "manifests": [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + sha(man), "size": len(man)}]}).encode()
    top = {"oci-layout": b'{"imageLayoutVersion":"1.0.0"}', "index.json": index}
    for d_, b_ in blobs.items():
        top["blobs/sha256/" + d_] = b_
    return tar_bytes(top)


def rd(n):
    return read(C[n])


if all(k in C for k in ("elf_a", "nginx_weak", "cert_good", "cert_weak")):
    emit("containers/oci/single_layer.tar", oci([{"usr/bin/app": rd("elf_a"), "etc/nginx/nginx.conf": rd("nginx_weak"), "etc/ssl/server.crt": rd("cert_good")}]), ids("elf_a", "nginx_weak", "cert_good"), "oci", "OCI layout, one layer", ["oci", "single-layer"])
    emit("containers/oci/multi_layer.tar", oci([{"usr/bin/app": rd("elf_a")}, {"etc/nginx/nginx.conf": rd("nginx_strong")}, {"etc/ssl/server.crt": rd("cert_good")}]), ids("elf_a", "nginx_strong", "cert_good"), "oci", "OCI layout, three layers", ["oci", "multi-layer"])
    # a weak certificate and weak nginx config are added in layer 1 and deleted by whiteouts in layer 2: the merged filesystem has neither
    deleted = oci([{"usr/bin/app": rd("elf_a"), "etc/ssl/old.crt": rd("cert_weak"), "etc/nginx/nginx.conf": rd("nginx_weak")}, {"etc/nginx/nginx.conf": rd("nginx_strong")}], whiteouts={1: ["etc/ssl/old.crt"]})
    emit("containers/oci/deleted_layer_file.tar", deleted, ids("elf_a", "nginx_strong"), "oci", "OCI layout: layer 1 adds a weak certificate (RSA-1024/MD5) and a weak nginx config, layer 2 whiteouts the certificate and overrides the config; merged filesystem = binary + strong config", ["oci", "deleted-layer", "multi-layer", "decoy"],
         extra_must_not=[f for f in ("MD5",)])
    emit("containers/oci/distroless_like.tar", oci([{"usr/bin/app": rd("elf_a")}]), ids("elf_a"), "oci", "Distroless-style image: one static binary, no shell, no package manager, no config", ["oci", "distroless"])
    docker = tar_bytes({"manifest.json": json.dumps([{"Config": "config.json", "RepoTags": ["bench:latest"], "Layers": ["layer0.tar"]}]).encode(), "config.json": json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": []}}).encode(),
                        "layer0.tar": tar_bytes({"usr/bin/app": rd("elf_a"), "etc/ssl/server.crt": rd("cert_good")})})
    emit("containers/docker/save_style.tar", docker, ids("elf_a", "cert_good"), "docker-save", "docker save style tar (manifest.json + layer tar)", ["docker", "single-layer"])
# ---- nested archives (depth up to 5) --------------------------------------------------------------------------
if "jar" in C and "elf_a" in C and "cert_good" in C:
    jar = rd("jar")
    d2 = zip_bytes({"lib/app.jar": jar, "certs/server.crt": rd("cert_good")})                # depth: zip(2) -> jar(3)
    d3 = tar_bytes({"opt/bundle.zip": d2, "usr/bin/app": rd("elf_a")}, compress="gz")         # tar.gz(1) -> zip(2) -> jar(3)
    emit("containers/nested/depth3_tgz_zip_jar.tar.gz", d3, ids("jar", "cert_good", "elf_a"), "nested", "tar.gz containing a zip containing a jar (depth 3) plus a binary", ["nested", "depth-3"])
    img = oci([{"app/release.tar.gz": d3}])                                                      # image(1) -> layer(2) -> tar.gz(3) -> zip(4) -> jar(5)
    emit("containers/nested/depth5_oci_layer_tgz_zip_jar.tar", img, ids("jar", "cert_good", "elf_a"), "nested", "OCI image -> layer -> tar.gz -> zip -> jar (depth 5)", ["nested", "depth-5", "oci"])
    d4 = zip_bytes({"inner/level2.zip": zip_bytes({"inner/level3.zip": zip_bytes({"payload/server.crt": rd("cert_good")})})})
    emit("containers/nested/depth4_zip_zip_zip.zip", d4, ids("cert_good"), "nested", "zip in zip in zip (depth 4): one certificate at the bottom", ["nested", "depth-4"])
# ---- firmware-like images ------------------------------------------------------------------------------------------
fw = W / "fwroot"
shutil.rmtree(fw, ignore_errors=True)
for sub in ("bin", "etc/ssh", "etc/ssl", "etc/nginx"):
    (fw / sub).mkdir(parents=True)
used = []
for n, dest in (("elf_arm", "bin/app_arm64"), ("elf_armv7", "bin/app_armv7"), ("sshd_weak", "etc/ssh/sshd_config"), ("cert_weak", "etc/ssl/device.crt"), ("nginx_weak", "etc/nginx/nginx.conf")):
    if n in C:
        (fw / dest).write_bytes(read(C[n]))
        used.append(C[n])
        (fw / dest).chmod(0o755 if dest.startswith("bin") else 0o644)
if used:
    sq = W / "fw.squashfs"
    r = subprocess.run(["mksquashfs", str(fw), str(sq), "-noappend", "-quiet", "-all-root", "-mkfs-time", str(EPOCH), "-all-time", str(EPOCH), "-no-progress"], capture_output=True, text=True)
    if sq.exists():
        emit("containers/firmware/router_squashfs.sqsh", sq.read_bytes(), used, "firmware", "SquashFS root filesystem with ARM binaries and weak configs", ["firmware", "squashfs", "arm"], reproducible=True)
        blob = bytes(range(256)) * 64 + sq.read_bytes() + bytes(1024)
        emit("containers/firmware/raw_blob_with_squashfs.bin", blob, used, "firmware", "Raw firmware blob: 16 KiB header junk + embedded SquashFS at offset 0x4000 + trailer", ["firmware", "embedded-filesystem", "raw-blob"], reproducible=True)
    ext = W / "fw.ext4"
    r = subprocess.run(["mke2fs", "-q", "-t", "ext4", "-d", str(fw), "-E", "root_owner=0:0", "-U", "00000000-0000-0000-0000-000000000001", "-N", "128", str(ext), "4M"], capture_output=True, text=True, env={**os.environ, "E2FSPROGS_FAKE_TIME": str(EPOCH)})
    if ext.exists() and ext.stat().st_size:
        emit("containers/firmware/router_ext4.img", ext.read_bytes(), used, "firmware", "ext4 root filesystem image (mke2fs -d) with the same files", ["firmware", "ext4"], reproducible=False, note="ext4 image carries creation times/hash seeds")
(ROOT / "ground_truth" / "archive_component_groups.json").write_text(json.dumps(sorted(USED_GROUPS), indent=1))
em.flush()
print("emitted", len(em.ids), "archive inputs")
