"""Tiny writer for uncompressed draw.io (mxGraph) files, so every figure is reproducible and editable."""
from __future__ import annotations

from html import escape
from xml.sax.saxutils import quoteattr

INK, MUTED, LINE, PANEL, PANEL_LINE = "#1d1d1b", "#52514e", "#5f5e5a", "#f4f4f2", "#c9c8c2"
BLUE, BLUE_T, ORANGE, ORANGE_T, AQUA, AQUA_T = "#2a78d6", "#e9f1fb", "#eb6834", "#fdeee7", "#1baf7a", "#e6f6ef"
FONT = "fontFamily=Helvetica;"


def lbl(title: str, detail: str = "", size: int = 11, dsize: int = 9) -> str:
    t = f"<b style='font-size:{size}px'>{title}</b>"
    if detail:
        t += f"<br><span style='font-size:{dsize}px;color:{MUTED}'>{detail}</span>"
    return t


class Diagram:
    def __init__(self, name: str):
        self.name, self.cells, self.n = name, [], 0

    def _id(self, p="c"):
        self.n += 1
        return f"{p}{self.n}"

    def box(self, x, y, w, h, label, kind="std", extra="", parent="1"):
        base = f"rounded=1;arcSize=7;whiteSpace=wrap;html=1;{FONT}fontSize=11;fontColor={INK};spacing=4;"
        style = {
            "std": f"fillColor=#ffffff;strokeColor={LINE};strokeWidth=1.2;",
            "ours": f"fillColor={BLUE_T};strokeColor={BLUE};strokeWidth=1.6;",
            "data": f"fillColor={ORANGE_T};strokeColor={ORANGE};strokeWidth=1.4;",
            "aux": f"fillColor={AQUA_T};strokeColor={AQUA};strokeWidth=1.4;",
            "ghost": f"fillColor=#ffffff;strokeColor={LINE};strokeWidth=1.1;dashed=1;dashPattern=4 3;",
            "note": f"fillColor=none;strokeColor=none;align=left;verticalAlign=top;",
        }[kind]
        i = self._id()
        self.cells.append(("v", i, label, base + style + extra, (x, y, w, h), parent))
        return i

    def panel(self, x, y, w, h, title, extra=""):
        style = (f"rounded=1;arcSize=2;html=1;{FONT}fillColor={PANEL};strokeColor={PANEL_LINE};strokeWidth=1;verticalAlign=top;"
                 f"align=left;spacingLeft=10;spacingTop=4;fontSize=11;fontStyle=1;fontColor={MUTED};" + extra)
        i = self._id("p")
        self.cells.append(("v", i, title, style, (x, y, w, h), "1"))
        return i

    def text(self, x, y, w, h, label, size=10, color=MUTED, align="left", extra=""):
        style = f"text;html=1;{FONT}fontSize={size};fontColor={color};align={align};verticalAlign=middle;whiteSpace=wrap;" + extra
        i = self._id("t")
        self.cells.append(("v", i, label, style, (x, y, w, h), "1"))
        return i

    def shape(self, x, y, w, h, shape, label="", color=BLUE, extra=""):
        style = (f"shape={shape};html=1;{FONT}verticalLabelPosition=bottom;verticalAlign=top;labelPosition=center;align=center;"
                 f"fillColor={color};strokeColor=none;fontSize=10;fontColor={INK};spacingTop=-2;" + extra)
        i = self._id("s")
        self.cells.append(("v", i, label, style, (x, y, w, h), "1"))
        return i

    def person(self, x, y, label, role="user", color=BLUE):
        return self.shape(x, y, 34, 38, f"mxgraph.office.users.{role}", label, color, "whiteSpace=wrap;")

    def cyl(self, x, y, w, h, label, kind="data"):
        fill, stroke = {"data": (ORANGE_T, ORANGE), "std": ("#ffffff", LINE), "aux": (AQUA_T, AQUA), "ours": (BLUE_T, BLUE)}[kind]
        style = (f"shape=cylinder3;whiteSpace=wrap;html=1;boundedLbl=1;backgroundOutline=1;size=7;{FONT}fontSize=10;fontColor={INK};"
                 f"fillColor={fill};strokeColor={stroke};strokeWidth=1.3;")
        i = self._id("d")
        self.cells.append(("v", i, label, style, (x, y, w, h), "1"))
        return i

    def doc(self, x, y, w, h, label, kind="data"):
        fill, stroke = {"data": (ORANGE_T, ORANGE), "std": ("#ffffff", LINE), "ours": (BLUE_T, BLUE), "aux": (AQUA_T, AQUA)}[kind]
        style = (f"shape=note;whiteSpace=wrap;html=1;size=10;{FONT}fontSize=10;fontColor={INK};fillColor={fill};strokeColor={stroke};"
                 "strokeWidth=1.3;spacing=3;")
        i = self._id("d")
        self.cells.append(("v", i, label, style, (x, y, w, h), "1"))
        return i

    def edge(self, s, t, label="", pts=(), kind="std", extra="", exit=None, entry=None):
        base = (f"edgeStyle=orthogonalEdgeStyle;rounded=1;arcSize=10;html=1;{FONT}fontSize=9;fontColor={MUTED};"
                f"labelBackgroundColor=#ffffff;endArrow=blockThin;endFill=1;endSize=5;jumpStyle=arc;")
        style = {"std": f"strokeColor={LINE};strokeWidth=1.3;",
                 "ours": f"strokeColor={BLUE};strokeWidth=1.6;",
                 "data": f"strokeColor={ORANGE};strokeWidth=1.4;",
                 "aux": f"strokeColor={AQUA};strokeWidth=1.4;dashed=1;dashPattern=5 3;",
                 "dash": f"strokeColor={LINE};strokeWidth=1.2;dashed=1;dashPattern=5 3;"}[kind]
        if exit:
            style += f"exitX={exit[0]};exitY={exit[1]};exitDx=0;exitDy=0;"
        if entry:
            style += f"entryX={entry[0]};entryY={entry[1]};entryDx=0;entryDy=0;"
        i = self._id("e")
        self.cells.append(("e", i, label, base + style + extra, (s, t, pts), "1"))
        return i

    def xml(self) -> str:
        out = [f'<mxfile host="drawio" type="device"><diagram id="{self.name}" name="{self.name}">'
               '<mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" '
               'page="0" pageScale="1" pageWidth="1100" pageHeight="850" math="0" shadow="0"><root><mxCell id="0"/><mxCell id="1" parent="0"/>']
        for c in self.cells:
            if c[0] == "v":
                _, i, label, style, (x, y, w, h), parent = c
                out.append(f'<mxCell id="{i}" value={quoteattr(label)} style={quoteattr(style)} vertex="1" parent="{parent}">'
                           f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>')
            else:
                _, i, label, style, (s, t, pts), parent = c
                p = "".join(f'<mxPoint x="{px}" y="{py}"/>' for px, py in pts)
                arr = f'<Array as="points">{p}</Array>' if pts else ""
                out.append(f'<mxCell id="{i}" value={quoteattr(label)} style={quoteattr(style)} edge="1" parent="{parent}" source="{s}" target="{t}">'
                           f'<mxGeometry relative="1" as="geometry">{arr}</mxGeometry></mxCell>')
        out.append("</root></mxGraphModel></diagram></mxfile>")
        return "\n".join(out)
