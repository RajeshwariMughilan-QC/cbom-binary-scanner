"""Generate the abstract's draw.io figures, then export them to PDF with draw.io desktop.

    python gen_figures.py            # writes drawio/*.drawio and *.pdf next to this file

Layouts are computed here so boxes line up exactly; edit the text below, not the XML.
Style: flat technical diagram. Thin grey lines, light muted fills, no shadows. The sand
strip in an analysis box is the knowledge it uses; the dashed outline is the deep-scan
--ghidra path. Drawn ~600 px wide and printed near full text width.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from xml.sax.saxutils import quoteattr

HERE = Path(__file__).resolve().parent
DRAWIO = Path(r"C:\Program Files\draw.io\draw.io.exe")

FONT = "fontFamily=Helvetica;"
MONO = "fontFamily=Courier New;"
INK = "#1f2933"
MUTED = "#5f6b7a"
LINE = "#5b6573"

INPUT = "#eceff3"  # the binary
PART = "#ffffff"  # what is extracted from it
KNOW = "#f3efe5"  # knowledge a step uses (sand)
FUSE = "#ebedf3"  # correlator (grey-lavender)
OUT = "#e6edf2"  # CBOM (grey-blue)
CODE = "#f6f7f9"  # code excerpts


class Diagram:
    def __init__(self) -> None:
        self.cells: list[str] = []
        self.n = 2

    def _id(self) -> str:
        self.n += 1
        return f"c{self.n}"

    def box(self, x, y, w, h, html="", *, fill="#ffffff", stroke=LINE, size=10, align="center",
            valign="middle", mono=False, arc=4, dashed=False, color=INK, bold=False,
            extra="") -> str:  # fmt: skip
        cid = self._id()
        style = (
            f"html=1;whiteSpace=wrap;rounded={1 if arc else 0};arcSize={arc};absoluteArcSize=1;"
            f"fillColor={fill};strokeColor={stroke};strokeWidth=1;fontSize={size};align={align};"
            f"verticalAlign={valign};fontColor={color};spacingLeft=5;spacingRight=5;spacingTop=2;"
            f"spacingBottom=2;{MONO if mono else FONT}{'dashed=1;dashPattern=5 3;' if dashed else ''}"
            f"{'fontStyle=1;' if bold else ''}{extra}"
        )
        self.cells.append(
            f'<mxCell id="{cid}" value={quoteattr(html)} style="{style}" vertex="1" parent="1">'
            f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>'
        )
        return cid

    def text(self, x, y, w, h, html, *, size=10, align="left", color=INK, bold=False,
             valign="middle", mono=False) -> str:  # fmt: skip
        return self.box(x, y, w, h, html, fill="none", stroke="none", size=size, align=align,
                        color=color, bold=bold, valign=valign, mono=mono, arc=0)  # fmt: skip

    def edge(self, a, b, *, label="", exit="", entry="", dashed=False, points=(),
             color=LINE, lift=0) -> None:  # fmt: skip
        cid = self._id()
        style = (
            f"html=1;edgeStyle=orthogonalEdgeStyle;rounded=0;endArrow=block;endFill=1;endSize=5;"
            f"strokeColor={color};strokeWidth=1.1;fontSize=9;fontColor={MUTED};{FONT}"
            f"labelBackgroundColor=none;{'dashed=1;' if dashed else ''}{exit}{entry}"
        )
        pts = "".join(f'<mxPoint x="{px}" y="{py}"/>' for px, py in points)
        geo = f'<Array as="points">{pts}</Array>' if pts else ""
        if lift:
            geo += f'<mxPoint x="0" y="{-lift}" as="offset"/>'
        self.cells.append(
            f'<mxCell id="{cid}" value={quoteattr(label)} style="{style}" edge="1" parent="1" '
            f'source="{a}" target="{b}"><mxGeometry relative="1" as="geometry">{geo}'
            f"</mxGeometry></mxCell>"
        )

    def save(self, name: str) -> Path:
        body = "".join(self.cells)
        xml = (
            '<mxfile host="drawio"><diagram name="fig"><mxGraphModel grid="0" page="0" '
            'pageWidth="850" pageHeight="1100"><root><mxCell id="0"/>'
            f'<mxCell id="1" parent="0"/>{body}</root></mxGraphModel></diagram></mxfile>'
        )
        path = HERE / "drawio" / f"{name}.drawio"
        path.parent.mkdir(exist_ok=True)
        path.write_text(xml, encoding="utf-8")
        return path


def lanes() -> Path:
    """Figure 1: what is read from the file, how each part is analysed and with which
    knowledge, what each yields, and how it is fused into the CBOM."""
    d = Diagram()
    x_in, w_in = 0, 60
    x_part, w_part = 72, 116
    x_an, w_an = 200, 206
    x_fu, w_fu = 512, 88
    top, h, gap = 22, 74, 8

    heads = ((x_in, w_in, "Input"), (x_part, w_part, "Read from the file"),
             (x_an, w_an, 'Analysis &nbsp;<font color="#8a7a55">(knowledge used)</font>'),
             (x_fu, w_fu, "Fusion"))  # fmt: skip
    for x, w, t in heads:
        d.text(x, 0, w + 60, 16, f"<b>{t}</b>", size=10, color=MUTED)

    rows = [
        ("<b>pclntab</b>: every function name",
         "kept by <i>-s -w</i>; scrambled by garble",
         "<b>Package and function matcher</b><br>longest-prefix import-path matching; unknown "
         "crypto-like packages flagged, not dropped",
         "278 packages, 54 functions, Go 1.15&ndash;1.27",
         "algorithm, library", False),
        ("<b>Build info</b>: toolchain, modules, GODEBUG",
         "kept by <i>-s -w</i> and garble",
         "<b>Release resolver</b><br>toolchain lookup of default TLS groups, versions and "
         "suites; GODEBUG overrides applied",
         "per-release defaults, generated from Go source",
         "TLS defaults", False),
        ("<b>.rodata, .data</b>: constant tables",
         "kept by <i>-s -w</i> and garble",
         "<b>Table matcher</b><br>byte-signature matching (YARA): S-boxes, curve parameters, "
         "ML-KEM &zeta; tables, DER OIDs",
         "constant signatures (YARA, exact tables)",
         "primitive, curve", False),
        ("<b>.text</b>: instruction operands",
         "kept by <i>-s -w</i> and garble",
         "<b>Operand matcher</b><br>per-function immediate matching (Capstone); 32 KiB "
         "windows where unwind data is missing",
         "operand-word rules per algorithm",
         "MD5, SHA-1/2, ChaCha", False),
        ("<b>Crypto call sites</b>",
         "needs names: lost under garble",
         "<b>Call-site recovery</b> (Ghidra)<br>argument recovery under Go's "
         "register ABI; rule matching; key linking across calls",
         "120 call rules (98 vendored from PQCA)",
         "key size, curve, hash", True),
    ]  # fmt: skip

    an_ids = []
    for i, (part, keep, method, know, out, deep) in enumerate(rows):
        y = top + i * (h + gap)
        p = d.box(x_part, y, w_part, h,
                  f'{part}<br><font color="{MUTED}" style="font-size:9px"><i>{keep}</i></font>',
                  fill=PART, dashed=deep, align="left")  # fmt: skip
        a = d.box(x_an, y, w_an, h, "", fill="#ffffff", dashed=deep)
        d.text(x_an + 2, y + 1, w_an - 4, h - 18, method, size=10, valign="top")
        d.box(x_an + 1, y + h - 17, w_an - 2, 16, know, fill=KNOW, stroke="none", size=9,
              color="#5c4f30", arc=0, align="left")  # fmt: skip
        d.edge(p, a, dashed=deep)
        an_ids.append((a, y, out, deep))

    span = 5 * h + 4 * gap
    d.box(x_in, top, w_in, span,
          '<b>Go<br>binary</b><br><br><font color="#4b5563">ELF<br>PE<br>Mach-O'
          "<br><br>amd64<br>arm64<br><br>stripped<br>or not</font>", fill=INPUT)  # fmt: skip
    for i in range(5):
        y = top + i * (h + gap) + h / 2
        d.cells.append(
            f'<mxCell id="{d._id()}" style="html=1;endArrow=block;endFill=1;endSize=5;'
            f'strokeColor={LINE};strokeWidth=1.1;{"dashed=1;" if i == 4 else ""}" edge="1" '
            f'parent="1"><mxGeometry relative="1" as="geometry"><mxPoint x="{x_in + w_in}" '
            f'y="{y}" as="sourcePoint"/><mxPoint x="{x_part}" y="{y}" as="targetPoint"/>'
            "</mxGeometry></mxCell>"
        )

    fuse_h = span
    corr = d.box(x_fu, top, w_fu, fuse_h, "<b>Correlator</b>", fill=FUSE, valign="top")
    steps = [("1 Merge", "one entry per algorithm"),
             ("2 Confidence", "names (N2) + constants (N3)"),
             ("3 Usage", "present, linked or called"),
             ("4 Coverage", "blind spots reported as flags")]  # fmt: skip
    sgap = 14
    sy = top + 24
    sh = (fuse_h - 24 - 6 - 3 * sgap) / 4
    prev = None
    for k, (name, what) in enumerate(steps):
        cur = d.box(x_fu + 6, sy + k * (sh + sgap), w_fu - 12, sh,
                    f'<b>{name}</b><br><font style="font-size:9px">{what}</font>',
                    fill="#ffffff", size=10)  # fmt: skip
        if prev is not None:
            d.edge(prev, cur, exit="exitX=0.5;exitY=1;", entry="entryX=0.5;entryY=0;")
        prev = cur
    cbom = d.box(x_an, top + fuse_h + 16, x_fu + w_fu - x_an, 24,
                 "<b>CBOM</b>&nbsp; CycloneDX 1.6/1.7: algorithms with parameters, call sites "
                 "and coverage flags", fill=OUT)  # fmt: skip
    d.edge(corr, cbom, exit="exitX=0.5;exitY=1;", entry="entryX=0.84;entryY=0;")
    for a, y, out, deep in an_ids:
        d.edge(a, corr, label=out, dashed=deep, exit="exitX=1;exitY=0.5;",
               entry=f"entryX=0;entryY={(y + h / 2 - top) / fuse_h:.3f};", lift=8)  # fmt: skip
    d.text(x_in, top + span + 20, 200, 14,
           f'<font color="{MUTED}"><i>dashed: deep scan,</i> --ghidra</font>', size=9)
    return d.save("fig_lanes")


def code(lines: list[str]) -> str:
    return '<div style="text-align:left;line-height:1.3">' + "<br>".join(lines) + "</div>"


def params() -> Path:
    """Figure 2: one call followed from machine code to a CBOM field, then other shapes."""
    d = Diagram()
    y, h = 18, 100
    cols = [(0, 140, "Stripped binary (amd64)"), (176, 164, "Arguments at the call"),
            (372, 124, "Rule (from PQCA)"), (524, 76, "CBOM")]  # fmt: skip
    for x, w, t in cols:
        d.text(x, 0, w + 10, 16, f"<b>{t}</b>", size=10, color=MUTED)
    asm = code(["MOVQ rand.Reader,AX", "MOVQ rand.Reader+8,BX", "MOVL <b>$0xC00</b>,CX",
                "CALL rsa.GenerateKey"])  # fmt: skip
    rule = code(["rsa.generate_key", "arg&nbsp;&nbsp; = 2", "field = key_size",
                 "unit&nbsp; = bits"])  # fmt: skip
    a = d.box(cols[0][0], y, cols[0][1], h, asm, fill=CODE, mono=True, size=9)
    # registers at the CALL, as Ghidra types them under Go's register ABI: an interface
    # takes two registers (itab, data), so AX and BX together are argument 1
    fx, fw = cols[1][0], cols[1][1]
    f = d.box(fx, y, fw, h, "", fill="#ffffff", dashed=True)
    d.text(fx + 4, y + 2, fw - 8, 14, f'<font color="{MUTED}">GenerateKey(random, bits)</font>',
           size=9, mono=True)  # fmt: skip
    rx, rw, vx, vw = fx + 8, 30, fx + 44, fw - 52
    for j, reg in enumerate(("AX", "BX")):
        d.box(rx, y + 20 + j * 22, rw, 20, f"<b>{reg}</b>", fill=INPUT, mono=True, size=10, arc=0)
    d.box(vx, y + 20, vw, 42, "arg 1 &nbsp;<b>random</b><br>rand.Reader<br>"
          f'<font color="{MUTED}" style="font-size:8px">interface: itab + data</font>',
          fill=CODE, size=9, arc=0)  # fmt: skip
    d.box(rx, y + 70, rw, 22, "<b>CX</b>", fill=INPUT, mono=True, size=10, arc=0)
    d.box(vx, y + 70, vw, 22, "arg 2 &nbsp;<b>bits</b> = <b>3072</b>", fill=CODE, size=9, arc=0)
    r = d.box(cols[2][0], y, cols[2][1], h, rule, fill=KNOW, mono=True, size=9, color="#4a3f25")
    c = d.box(cols[3][0], y, cols[3][1], h,
              "<b>RSA</b><br><br>key size<br><b>3072 bits</b><br><br>usage<br><b>called</b>",
              fill=OUT, size=10)  # fmt: skip
    d.edge(a, f, label="Ghidra", lift=8, exit="exitX=1;exitY=0.5;", entry="entryX=0;entryY=0.5;",
           dashed=True)  # fmt: skip
    d.edge(f, r, label="match", lift=8, exit="exitX=1;exitY=0.5;", entry="entryX=0;entryY=0.5;")
    d.edge(r, c, label="emit", lift=8, exit="exitX=1;exitY=0.5;", entry="entryX=0;entryY=0.5;")

    y2 = y + h + 14
    d.text(0, y2, 600, 16, '<b>Other argument shapes</b> &nbsp;<font color="#5f6b7a">'
           "several possible values are kept as candidates, never guessed</font>",
           size=10)  # fmt: skip
    shapes = [
        ("Slice length", "aes.NewCipher(k)<br>len(k) = <b>32</b>", "AES-256"),
        ("Inlined constructor", "only the itab:<br>*sha256.Digest", "{SHA-224, SHA-256}"),
        ("Struct stores", "tls.Config{Curve-<br>Preferences: [<b>4588</b>]}", "X25519MLKEM768"),
        ("Key linking", "DecryptOAEP(k), k from<br>GenerateKey(r, <b>4096</b>)",
         "4096 bits, linked"),
    ]  # fmt: skip
    sw, sg = 144, 8
    for i, (name, src, out) in enumerate(shapes):
        x = i * (sw + sg)
        d.box(x, y2 + 20, sw, 18, f"<b>{name}</b>", fill=INPUT, size=10, arc=0)
        d.box(x, y2 + 38, sw, 36, src, fill=CODE, mono=True, size=9, arc=0)
        d.box(x, y2 + 74, sw, 20, out, fill="#ffffff", size=10, arc=0, bold=True)
    return d.save("fig_params")


def export(path: Path) -> None:
    out = path.with_suffix(".pdf")
    subprocess.run(
        [str(DRAWIO), "-x", "-f", "pdf", "--crop", "-o", str(out), str(path)],
        check=True, capture_output=True, timeout=180,
    )  # fmt: skip
    shutil.copy(out, HERE / out.name)
    out.unlink()


if __name__ == "__main__":
    for p in (lanes(), params()):
        export(p)
        print("exported", p.stem + ".pdf")
