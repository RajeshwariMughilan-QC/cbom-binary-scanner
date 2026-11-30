"""Slide 5 architecture as an editable draw.io file (the earlier native-shape layout, lane 5 highlighted)."""
import sys
from xml.sax.saxutils import escape
out = sys.argv[1]
U = 100                      # px per inch
PETROL, INK, MUTED, LINE, FAINT = "#134F5C", "#0B1F3A", "#5A6678", "#D5DAE1", "#F2F4F7"
TINT, STEEL = "#E3F0F2", "#7FB3BD"
ORANGE, ORANGE_D, PALE = "#F39C12", "#C26A0A", "#FFF4E0"
F = "fontFamily=Calibri;"
def pt(p): return round(p * U / 72, 1)
cells, n = [], [0]
def nid():
    n[0] += 1; return f"a{n[0]}"
def v(x, y, w, h, style, value=""):
    i = nid()
    cells.append(f'<mxCell id="{i}" value="{escape(value, {chr(34): "&quot;"})}" style="{style}" vertex="1" parent="1">'
                 f'<mxGeometry x="{x*U:.1f}" y="{y*U:.1f}" width="{w*U:.1f}" height="{h*U:.1f}" as="geometry"/></mxCell>')
    return i
def arrow(x1, y1, x2, y2, color, width=1.75, dashed=False):
    i = nid()
    st = f"html=1;endArrow=block;endFill=1;endSize=4;strokeColor={color};strokeWidth={width};" + ("dashed=1;" if dashed else "")
    cells.append(f'<mxCell id="{i}" style="{st}" edge="1" parent="1"><mxGeometry relative="1" as="geometry">'
                 f'<mxPoint x="{x1*U:.1f}" y="{y1*U:.1f}" as="sourcePoint"/><mxPoint x="{x2*U:.1f}" y="{y2*U:.1f}" as="targetPoint"/></mxGeometry></mxCell>')
def text(x, y, w, h, html, size, color=INK, align="left", valign="middle", bold=False):
    st = f"text;html=1;whiteSpace=wrap;strokeColor=none;fillColor=none;align={align};verticalAlign={valign};spacing=0;{F}fontSize={pt(size)};fontColor={color};" + ("fontStyle=1;" if bold else "")
    return v(x, y, w, h, st, html)
def rect(x, y, w, h, fill, stroke="none", sw=1, dashed=False, rounded=False):
    st = f"rounded={1 if rounded else 0};arcSize=6;absoluteArcSize=1;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};strokeWidth={sw};" + ("dashed=1;dashPattern=6 3;" if dashed else "")
    return v(x, y, w, h, st)

# columns and rows (inches)
XI, WI = 0.0, 1.1                # input
XR, WR = 1.55, 2.6               # read from the file
XA, WA = 4.65, 3.05              # analysis
XC, WC = 8.15, 3.3               # correlator
ROWS = [0.45, 1.2, 1.95, 2.7, 3.7]
BH = 0.48
# lane 5 highlight band (aggressive mode)
BY0, BY1 = 3.37, 4.38
rect(XI + WI + 0.12, BY0, XA + WA - (XI + WI) + 0.1, BY1 - BY0, PALE, ORANGE, 1.5, dashed=True, rounded=True)
text(XA + WA - 3.6, BY0 + 0.03, 3.55, 0.26,
     f'<b>Aggressive mode</b>&nbsp;&nbsp;<font color="{MUTED}">opt-in: --ghidra</font>', 12, ORANGE_D, align="right")

# headers
for x, t in [(XI, "Input"), (XR, "Read from the file"), (XA, "Analysis"), (XC, "Fusion")]:
    text(x, 0.0, 3, 0.3, t, 15, PETROL, bold=True)

# Go binary
rect(XI, ROWS[0], WI, ROWS[4] + BH - ROWS[0], INK)
text(XI, ROWS[0], WI, ROWS[4] + BH - ROWS[0],
     '<b><font style="font-size:%spx">Go<br>binary</font></b><br><br>ELF<br>PE<br>Mach-O<br><br>amd64<br>arm64<br><br>stripped<br>or not' % pt(18),
     12.5, "#FFFFFF", align="center")

read = [("pclntab", "function names"), ("Build info", "toolchain, modules, GODEBUG"), (".rodata, .data", "constant tables"),
        (".text", "instruction operands"), ("Crypto call sites", "decompile crypto callers")]
ana = [("Package and function matcher", "algorithm, library"), ("Release resolver", "default TLS groups"),
       ("Table matcher (YARA)", "S-boxes, curves, ML-KEM ζ, OIDs"), ("Operand matcher (Capstone)", "MD5, SHA-1/2, ChaCha"),
       ("Call-site recovery (Ghidra)", "key size, curve, hash")]
for i, y in enumerate(ROWS):
    deep = i == 4
    col = ORANGE if deep else PETROL
    acol = ORANGE if deep else MUTED
    # read box
    rect(XR, y, WR, BH, "#FFFFFF" if deep else FAINT, ORANGE if deep else LINE, 2 if deep else 1, dashed=deep)
    t, s_ = read[i]
    text(XR + 0.25, y + 0.02, WR - 0.3, BH - 0.04, f'<b><font style="font-size:{pt(15)}px">{t}</font></b><br><font color="{MUTED}">{s_}</font>', 12.5)
    # number badge
    v(XR - 0.13, y - 0.11, 0.28, 0.28, f"ellipse;html=1;fillColor={col};strokeColor=#FFFFFF;strokeWidth=1.5;{F}fontSize={pt(12)};fontColor=#FFFFFF;fontStyle=1;", str(i + 1))
    # analysis box
    rect(XA, y, WA, BH, "#FFFFFF", ORANGE if deep else LINE, 2 if deep else 1, dashed=deep)
    t, s_ = ana[i]
    text(XA + 0.15, y + 0.02, WA - 0.2, BH - 0.04, f'<b><font style="font-size:{pt(15)}px">{t}</font></b><br><font color="{MUTED}">→ {s_}</font>', 12.5)
    # arrows
    arrow(XI + WI, y + BH / 2, XR - 0.04, y + BH / 2, acol)
    arrow(XR + WR, y + BH / 2, XA - 0.04, y + BH / 2, acol)
    arrow(XA + WA, y + BH / 2, XC - 0.02, y + BH / 2, acol)

# correlator with all four stages
CY0, CY1 = ROWS[0], ROWS[4] + BH
rect(XC, CY0, WC, CY1 - CY0, TINT, PETROL, 1.5)
text(XC, CY0 + 0.05, WC, 0.32, "Correlator", 15, PETROL, align="center", bold=True)
stages = [("Merge", "one entry per algorithm"), ("Confidence", "names and constants agree"), ("Usage", "present, linked or called"), ("Coverage", "blind spots reported as flags")]
sx, sw_, sh = XC + 0.2, WC - 0.4, 0.5
sy = [CY0 + 0.45 + k * 0.78 for k in range(4)]
for k, (t, s_) in enumerate(stages):
    rect(sx, sy[k], sw_, sh, "#FFFFFF", STEEL, 1)
    text(sx, sy[k], sw_, sh, f'<b><font style="font-size:{pt(15)}px">{t}</font></b><br><font color="{MUTED}">{s_}</font>', 12.5, align="center")
    if k < 3:
        arrow(XC + WC / 2, sy[k] + sh, XC + WC / 2, sy[k + 1] - 0.02, PETROL, 1.5)

# CBOM bar
CB = CY1 + 0.28
arrow(XC + WC / 2, CY1, XC + WC / 2, CB - 0.02, PETROL, 1.5)
rect(XR, CB, XC + WC - XR, 0.36, PETROL)
text(XR, CB, XC + WC - XR, 0.36, '<b>CBOM</b>&nbsp;&nbsp;&nbsp;CycloneDX 1.6 / 1.7: algorithms with parameters, call sites and coverage flags', 14, "#FFFFFF", align="center")

xml = ('<mxfile host="drawio"><diagram name="slide5"><mxGraphModel grid="0" page="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>'
       + "".join(cells) + "</root></mxGraphModel></diagram></mxfile>")
open(out, "w", encoding="utf-8").write(xml)
print("wrote", out, len(cells), "cells")
