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
    """Figure 2: the deep scan's six steps, each with the worked RSA example's content."""
    d = Diagram()
    cw, gx, hh = 190, 15, 18  # card width, gap, header height
    row1, rh1 = 0, 140
    row2, rh2 = rh1 + 28, 150
    xs = [i * (cw + gx) for i in range(3)]

    def card(x, y, h, title, purpose, *, deep=True):
        outer = d.box(x, y, cw, h, "", fill="#ffffff", dashed=deep)
        d.box(x, y, cw, hh, f"<b>{title}</b>", fill=INPUT, size=10, arc=0, align="left",
              stroke="none")  # fmt: skip
        d.text(x + 2, y + hh + 2, cw - 4, 30, purpose, size=9, color=MUTED, valign="top")
        return outer

    def body_y(y):
        return y + hh + 34

    # 1 Selection
    c1 = card(xs[0], row1, rh1, "1&nbsp; Selection",
              "only functions that call a crypto API are decompiled")
    d.box(xs[0] + 8, body_y(row1), cw - 16, 70,
          code(["main.main", "&nbsp; calls crypto/rsa.GenerateKey", "main.decrypt",
                "&nbsp; calls crypto/rsa.DecryptOAEP",
                '<font color="#5f6b7a">all other functions: skipped</font>']),
          fill=CODE, mono=True, size=8, arc=0)  # fmt: skip

    # 2 Lifting
    c2 = card(xs[1], row1, rh1, "2&nbsp; Lifting",
              "Ghidra lifts each function to P-code; one fact per call")
    d.box(xs[1] + 8, body_y(row1), cw - 16, 70,
          code(["MOVQ rand.Reader,AX", "MOVQ rand.Reader+8,BX", "MOVL <b>$0xC00</b>,CX",
                "CALL rsa.GenerateKey",
                '<font color="#5f6b7a">fact: callee, caller, address</font>']),
          fill=CODE, mono=True, size=8, arc=0)  # fmt: skip

    # 3 Argument mapping
    c3 = card(xs[2], row1, rh1, "3&nbsp; Argument mapping",
              "arguments travel in registers; one value can span several")
    bx, by = xs[2] + 8, body_y(row1)
    d.text(bx, by - 2, cw - 16, 12, '<font color="#5f6b7a">GenerateKey(random, bits)</font>',
           size=8, mono=True)  # fmt: skip
    for j, reg in enumerate(("AX", "BX")):
        d.box(bx, by + 12 + j * 18, 26, 17, f"<b>{reg}</b>", fill=INPUT, mono=True, size=9,
              arc=0)  # fmt: skip
    d.box(bx + 30, by + 12, cw - 46, 35,
          'arg 1 <b>random</b> = rand.Reader<br><font color="#5f6b7a">interface: type + data'
          "</font>", fill=CODE, size=8, arc=0)  # fmt: skip
    d.box(bx, by + 51, 26, 17, "<b>CX</b>", fill=INPUT, mono=True, size=9, arc=0)
    d.box(bx + 30, by + 51, cw - 46, 17, "arg 2 <b>bits</b> = 0xC00", fill=CODE, size=8, arc=0)

    # 4 Value resolution
    c4 = card(xs[0], row2, rh2, "4&nbsp; Value resolution",
              "each argument becomes a typed value, whatever its shape")
    rows = [("constant", "0xC00", "3072"), ("slice length", "len(k) = 32", "AES-256"),
            ("inlined constructor", "itab *sha256.Digest", "SHA-224 or SHA-256"),
            ("struct store", "CurvePreferences 4588", "X25519MLKEM768")]  # fmt: skip
    ty = body_y(row2)
    for k, (shape, seen, value) in enumerate(rows):
        yy = ty + k * 21
        d.box(xs[0] + 8, yy, 64, 20, shape, fill=INPUT, size=8, arc=0)
        d.box(xs[0] + 72, yy, 110, 20,
              f'<font face="Courier New">{seen}</font><br><b>{value}</b>', fill=CODE, size=7,
              arc=0)  # fmt: skip

    # 5 Rules
    c5 = card(xs[1], row2, rh2, "5&nbsp; Rules",
              "a rule says which argument sets which field, in which unit")
    d.box(xs[1] + 8, body_y(row2), cw - 16, 56,
          code(["rsa.generate_key", "arg&nbsp;&nbsp; = 2", "field = key_size",
                "unit&nbsp; = bits"]), fill=KNOW, mono=True, size=8, arc=0,
          color="#4a3f25")  # fmt: skip
    d.text(xs[1] + 8, body_y(row2) + 58, cw - 16, 26,
           "120 rules: 98 from PQCA, 22 ours;<br>checked against Go's API listings", size=8,
           color=MUTED)  # fmt: skip

    # 6 Linking and ambiguity
    c6 = card(xs[2], row2, rh2, "6&nbsp; Linking and ambiguity",
              "keys inherit their maker's size; unsure values stay sets")
    d.box(xs[2] + 8, body_y(row2), cw - 16, 46,
          code(["k = GenerateKey(r, 4096)", "DecryptOAEP(h, k, ...)",
                "<b>key_size 4096, linked</b>"]), fill=CODE, mono=True, size=8,
          arc=0)  # fmt: skip
    d.box(xs[2] + 8, body_y(row2) + 50, cw - 16, 34,
          "OAEP hash: <b>{SHA-224, SHA-256}</b><br>kept as candidates, never guessed",
          fill=CODE, size=8, arc=0)  # fmt: skip

    # flow between steps: 1-2-3 across, 3 down to 4, 4-5-6 across, 6 to the CBOM entry
    d.edge(c1, c2, exit="exitX=1;exitY=0.5;", entry="entryX=0;entryY=0.5;")
    d.edge(c2, c3, exit="exitX=1;exitY=0.5;", entry="entryX=0;entryY=0.5;")
    d.edge(c3, c4, exit="exitX=0.5;exitY=1;", entry="entryX=0.5;entryY=0;",
           points=((xs[2] + cw / 2, row1 + rh1 + 14), (xs[0] + cw / 2, row1 + rh1 + 14)))
    d.edge(c4, c5, exit="exitX=1;exitY=0.5;", entry="entryX=0;entryY=0.5;")
    d.edge(c5, c6, exit="exitX=1;exitY=0.5;", entry="entryX=0;entryY=0.5;")

    oy = row2 + rh2 + 16
    out = d.box(0, oy, 3 * cw + 2 * gx, 24,
                "<b>CBOM entry</b>&nbsp;&nbsp; RSA &nbsp;&middot;&nbsp; key size 3072 bits "
                "&nbsp;&middot;&nbsp; usage: called &nbsp;&middot;&nbsp; call site main.main",
                fill=OUT, size=10)  # fmt: skip
    d.edge(c6, out, exit="exitX=0.5;exitY=1;", entry="entryX=0.83;entryY=0;")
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
