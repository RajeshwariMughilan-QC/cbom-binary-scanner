// Builds ICSP2026_Finding_What_to_Migrate.pptx (ICSP 2026 abstract talk), v3:
// the reference deck's theme and explainability (petrol header band, framing subtitle, orange takeaway
// line, dark code panels, numbered lane markers) with v2's real measured data.
// Run:  NODE_PATH=<dir with pptxgenjs, react-icons, react, react-dom, sharp> PPTX_SKILL=<pptx skill dir> node build_deck.js
// Every number is traced in NUMBERS.md.
const path = require("path");
const pptxgen = require("pptxgenjs");
const React = require("react");
const ReactDOMServer = require("react-dom/server");
const sharp = require("sharp");
const Fa = require("react-icons/fa");
const { applyTheme } = require(process.env.PPTX_SKILL + "/scripts/apply_theme.js");

const OUT = path.join(__dirname, "ICSP2026_Finding_What_to_Migrate.pptx");
const A = (f) => path.join(__dirname, "assets", f);

// ---------- palette taken from the reference deck ----------
const PETROL = "134F5C", INK = "0B1F3A", MUTED = "5A6678", LINE = "D5DAE1", FAINT = "F2F4F7";
const TINT = "E3F0F2", STEEL = "7FB3BD", STEEL_T = "CFE3E7";
const ORANGE = "F39C12", ORANGE_D = "C26A0A", GREEN = "1E8E5A", RED = "C0392B", GREY = "C9D3DD";
const CODE_BG = "0F2A33", CODE_FG = "E6EDF3", CODE_GREEN = "5FD38D", CODE_GOLD = "F9D58B", CODE_RED = "FF7A6B", CODE_DIM = "8FA3AD";
const THEME = {
  name: "ICSP Go CBOM", headFontFace: "Calibri", bodyFontFace: "Calibri",
  colors: { dk1: INK, lt1: "FFFFFF", dk2: PETROL, lt2: FAINT, accent1: PETROL, accent2: ORANGE, accent3: RED, accent4: GREEN, accent5: STEEL, accent6: MUTED, hlink: PETROL, folHlink: "5B3F9E" },
};
const MONO = "Consolas";

async function icon(Comp, color = "FFFFFF") {
  const svg = ReactDOMServer.renderToStaticMarkup(React.createElement(Comp, { color: "#" + color, size: 256 }));
  return "image/svg+xml;base64," + Buffer.from(svg).toString("base64");
}

async function main() {
  const IC = {
    cubes: await icon(Fa.FaCubes), eraser: await icon(Fa.FaEraser), chip: await icon(Fa.FaMicrochip),
    key: await icon(Fa.FaKey), shield: await icon(Fa.FaShieldAlt),
    eyeslash: await icon(Fa.FaEyeSlash), mask: await icon(Fa.FaUserSecret), random: await icon(Fa.FaRandom),
  };

  const pres = new pptxgen();
  pres.layout = "LAYOUT_WIDE"; // 13.333 x 7.5
  pres.theme = { headFontFace: "Calibri", bodyFontFace: "Calibri" };
  pres.title = "Finding What to Migrate: Parameter-Aware Cryptographic Inventories of Go Binaries";
  pres.author = "Preet Raj Gupta, Rajeshwari M, Santhosh Radhai";
  pres.company = "QClairvoyance Quantum Labs";
  const W = 13.333, M = 0.6, CW = W - 2 * M, R = W - M;
  const TOP = 1.5, TAKE_Y = 6.38;

  pres.defineSlideMaster({
    title: "CONTENT",
    background: { color: "FFFFFF" },
    objects: [
      { placeholder: { options: { name: "title", type: "title", x: 1.45, y: 0, w: W - 2.9, h: 0.85, fontFace: "Calibri", fontSize: 26, bold: true, color: "FFFFFF", align: "center", valign: "middle", margin: 0 }, text: "" } },
    ],
  });
  pres.defineSlideMaster({ title: "DARK", background: { color: PETROL }, objects: [] });

  // ---------- helpers ----------
  const tb = (s, text, o) => s.addText(text, Object.assign({ isTextBox: true, margin: 0, color: INK, fontSize: 14, valign: "top", fontFace: "Calibri" }, o));
  const rect = (s, o) => s.addShape(pres.shapes.RECTANGLE, Object.assign({ line: { type: "none" } }, o));
  const card = (s, x, y, w, h, fill) => s.addShape(pres.shapes.RECTANGLE, { x, y, w, h, fill: { color: fill || FAINT }, line: { type: "none" }, shadow: { type: "outer", color: "9AA5B1", opacity: 0.35, blur: 6, offset: 1.5, angle: 90 } });
  const hline = (s, x, y, w, color, pt) => s.addShape(pres.shapes.LINE, { x, y, w, h: 0, line: { color: color || LINE, width: pt || 0.75 } });
  const vline = (s, x, y, h, color, pt, dash) => s.addShape(pres.shapes.LINE, { x, y, w: 0, h, line: { color: color || LINE, width: pt || 0.75, dashType: dash || "solid" } });
  const arrowR = (s, x, y, w, color) => s.addShape(pres.shapes.LINE, { x, y, w, h: 0, line: { color: color || PETROL, width: 2, endArrowType: "triangle" } });
  const num = (s, n, x, y, d, fill) => {
    s.addShape(pres.shapes.OVAL, { x, y, w: d, h: d, fill: { color: fill || PETROL }, line: { type: "none" } });
    tb(s, String(n), { x, y, w: d, h: d, align: "center", valign: "middle", bold: true, fontSize: d > 0.4 ? 14 : 11, color: "FFFFFF" });
  };
  const iconCircle = (s, data, x, y, d, fill) => {
    s.addShape(pres.shapes.OVAL, { x, y, w: d, h: d, fill: { color: fill || PETROL }, line: { type: "none" } });
    s.addImage({ data, x: x + d * 0.25, y: y + d * 0.25, w: d * 0.5, h: d * 0.5 });
  };
  const codePanel = (s, lines, x, y, w, h, o = {}) => {
    rect(s, { x, y, w, h, fill: { color: CODE_BG } });
    const runs = [];
    lines.forEach((ln, i) => ln.forEach(([t, c, b], j) => runs.push({ text: t, options: { color: c || CODE_FG, bold: !!b, breakLine: j === ln.length - 1 && i < lines.length - 1 } })));
    tb(s, runs, { x: x + 0.22, y, w: w - 0.4, h, fontFace: MONO, fontSize: o.fontSize || 13, valign: "middle", paraSpaceAfter: o.gap || 3, align: o.align || "left" });
  };
  const varrow = (s, x, y, h, color) => s.addShape(pres.shapes.LINE, { x, y, w: 0, h, line: { color: color || PETROL, width: 1.5, endArrowType: "triangle" } });
  const box = (s, x, y, w, h, fill, line) => s.addShape(pres.shapes.RECTANGLE, { x, y, w, h, fill: { color: fill }, line: line || { type: "none" } });
  const twoLine = (s, a, b, x, y, w, h, o = {}) => tb(s, [{ text: a, options: { bold: true, color: o.c1 || INK, fontSize: o.s1 || 13, breakLine: true } }, { text: b, options: { color: o.c2 || MUTED, fontSize: o.s2 || 11.5 } }], { x, y, w, h, valign: "middle", align: o.align || "left" });
  const subtitle = (s, t) => tb(s, t, { x: M, y: 0.98, w: CW, h: 0.36, fontSize: 15, color: MUTED, align: "center", valign: "middle" });
  const takeaway = (s, t, y) => {
    rect(s, { x: M, y: y || TAKE_Y, w: CW, h: 0.5, fill: { color: ORANGE } });
    tb(s, t, { x: M, y: y || TAKE_Y, w: CW, h: 0.5, fontSize: 16, bold: true, color: INK, align: "center", valign: "middle" });
  };
  const source = (s, t, y) => tb(s, t, { x: M, y: y || 6.75, w: CW, h: 0.28, fontSize: 9.5, italic: true, color: MUTED });
  const chartText = { catAxisLabelFontFace: "+mn-lt", valAxisLabelFontFace: "+mn-lt", dataLabelFontFace: "+mn-lt", titleFontFace: "+mn-lt", legendFontFace: "+mn-lt" };
  // header band with logos and the reference footer, as ordinary shapes on every slide (editable in place)
  function chrome(s) {
    rect(s, { x: 0, y: 0, w: W, h: 0.85, fill: { color: PETROL }, objectName: "Header band" });
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.12, y: 0.08, w: 0.72, h: 0.69, rectRadius: 0.06, fill: { color: "FFFFFF" }, line: { type: "none" }, objectName: "Logo tile left" });
    s.addImage({ path: A("logo_nitw.png"), x: 0.16, y: 0.105, w: 0.64, h: 0.64, altText: "NIT Warangal logo", objectName: "NIT Warangal logo" });
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: W - 1.4, y: 0.08, w: 1.28, h: 0.69, rectRadius: 0.06, fill: { color: "FFFFFF" }, line: { type: "none" }, objectName: "Logo tile right" });
    s.addImage({ path: A("logo_qclair.png"), x: W - 1.355, y: 0.11, w: 1.19, h: 0.64, altText: "QClairvoyance logo", objectName: "QClairvoyance logo" });
    rect(s, { x: 0, y: 6.9, w: W, h: 0.6, fill: { color: PETROL }, objectName: "Footer band" });
    tb(s, [{ text: "Web: www.qclairvoyance.com", options: { breakLine: true } }, { text: "Contact: preetraj@qclairvoyance.in" }], { x: 0.2, y: 6.9, w: 3.5, h: 0.6, fontSize: 9, color: "FFFFFF", valign: "middle", objectName: "Footer contact" });
    tb(s, "ICSP 2026  |  NIT Warangal", { x: W / 2 - 2.5, y: 6.9, w: 5, h: 0.6, fontSize: 14, color: "FFFFFF", align: "center", valign: "middle", objectName: "Footer venue" });
    s.slideNumber = { x: W - 0.95, y: 6.98, w: 0.6, h: 0.4, fontFace: "Calibri", fontSize: 12, color: "FFFFFF", align: "right" };
  }
  function content(title, section, sub) {
    const s = pres.addSlide({ masterName: "CONTENT", sectionTitle: section });
    chrome(s);
    s.addText(title, { placeholder: "title" });
    if (sub) subtitle(s, sub);
    return s;
  }
  const one = (c) => (c && typeof c === "object" && !Array.isArray(c) && !c.draw ? [c] : c);
  // reference-style table: petrol header, zebra rows
  function table(s, x, y, colW, rows, o = {}) {
    const rh = o.rowH || 0.46, hh = o.headH || 0.42, tw = colW.reduce((a, b) => a + b, 0);
    rect(s, { x, y, w: tw, h: hh, fill: { color: PETROL } });
    let cx = x;
    rows[0].forEach((h, j) => { tb(s, one(h), { x: cx + 0.1, y, w: colW[j] - 0.2, h: hh, fontSize: o.headSize || 13, bold: true, color: "FFFFFF", valign: "middle" }); cx += colW[j]; });
    rows.slice(1).forEach((r, i) => {
      const ry = y + hh + i * rh;
      const fill = o.highlight === i ? TINT : i % 2 ? FAINT : null;
      if (fill) rect(s, { x, y: ry, w: tw, h: rh, fill: { color: fill } });
      cx = x;
      r.forEach((cell, j) => {
        if (cell && cell.draw) cell.draw(s, cx, ry, colW[j], rh);
        else tb(s, one(cell), Object.assign({ x: cx + 0.1, y: ry, w: colW[j] - 0.2, h: rh, fontSize: o.fontSize || 14, color: INK, valign: "middle" }, (o.colOpts && o.colOpts[j]) || {}, o.highlight === i ? { bold: true } : {}));
        cx += colW[j];
      });
    });
    hline(s, x, y + hh + (rows.length - 1) * rh, tw, LINE, 0.75);
    return y + hh + (rows.length - 1) * rh;
  }

  // =============== 1. Title ===============
  pres.addSection({ title: "Opening" });
  {
    const s = pres.addSlide({ masterName: "DARK", sectionTitle: "Opening" });
    tb(s, "ICSP 2026  |  5th International Conference on Security & Privacy  |  NIT Warangal", { x: M, y: 0.5, w: CW, h: 0.35, fontSize: 14, color: "FFFFFF", align: "center" });
    tb(s, "Recovering Cryptographic Parameters from Stripped Go Binaries for Post-Quantum Migration", { x: 1.2, y: 1.1, w: W - 2.4, h: 1.25, fontSize: 32, bold: true, color: "FFFFFF", align: "center", valign: "middle" });
    tb(s, "Parameter-aware cryptographic inventories (CBOMs) from Go binaries", { x: M, y: 2.6, w: CW, h: 0.45, fontSize: 20, color: CODE_GOLD, align: "center" });
    tb(s, "Preet Raj Gupta, Cryptography Analyst", { x: M, y: 3.3, w: CW, h: 0.4, fontSize: 18, bold: true, color: "FFFFFF", align: "center" });
    tb(s, "Co-authors: Rajeshwari M, Santhosh V", { x: M, y: 3.7, w: CW, h: 0.35, fontSize: 15, color: "FFFFFF", align: "center" });
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 4.52, y: 4.45, w: 1.25, h: 1.25, rectRadius: 0.1, fill: { color: "FFFFFF" }, line: { type: "none" }, objectName: "Logo tile left" });
    s.addImage({ path: A("logo_nitw.png"), x: 4.59, y: 4.52, w: 1.11, h: 1.11, altText: "NIT Warangal logo", objectName: "NIT Warangal logo" });
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 6.52, y: 4.45, w: 2.3, h: 1.25, rectRadius: 0.4, fill: { color: "FFFFFF" }, line: { type: "none" }, objectName: "Logo tile right" });
    s.addImage({ path: A("logo_qclair.png"), x: 6.62, y: 4.505, w: 2.1, h: 1.135, altText: "QClairvoyance logo", objectName: "QClairvoyance logo" });
    tb(s, "QClairvoyance Quantum Labs, Hyderabad, India", { x: M, y: 5.95, w: CW, h: 0.35, fontSize: 14, color: "FFFFFF", align: "center" });
    s.addNotes(
      "Good morning. I am Preet Raj Gupta from QClairvoyance Quantum Labs; this is joint work with Rajeshwari M and Santhosh V.\n" +
      "One practical question in post-quantum migration: given a compiled Go program, which algorithms does it use, and with which key sizes, curves and TLS groups?\n" +
      "Order: the problem, why existing tools are not enough, our scanner, results on test and real binaries, limitations."
    );
  }

  // =============== 2. Problem ===============
  pres.addSection({ title: "Problem" });
  {
    const s = content("A migration plan needs parameters, not just names", "Problem",
      "Post-quantum migration begins with a Cryptographic Bill of Materials (CBOM)");
    const pw = 4.9, ph = 1.55, y = 1.75;
    const lx = M + 0.35, rx = R - 0.35 - pw;
    rect(s, { x: lx, y, w: pw, h: 0.45, fill: { color: "8593A3" } });
    tb(s, "Presence only", { x: lx, y, w: pw, h: 0.45, fontSize: 17, bold: true, color: "FFFFFF", align: "center", valign: "middle" });
    codePanel(s, [[["name: ", CODE_DIM], ["RSA", CODE_FG]], [["name: ", CODE_DIM], ["ECDSA", CODE_FG]], [["name: ", CODE_DIM], ["PBKDF2", CODE_FG]]], lx, y + 0.45, pw, ph, { fontSize: 15, gap: 5 });
    tb(s, "which algorithms are present", { x: lx, y: y + 0.45 + ph + 0.08, w: pw, h: 0.32, fontSize: 14, color: MUTED, align: "center" });
    rect(s, { x: rx, y, w: pw, h: 0.45, fill: { color: PETROL } });
    tb(s, "Parameter-aware", { x: rx, y, w: pw, h: 0.45, fontSize: 17, bold: true, color: "FFFFFF", align: "center", valign: "middle" });
    codePanel(s, [
      [["RSA", CODE_GREEN, true], ["   3072 bits   ", CODE_FG], ["@ 0x4d03f0", CODE_DIM]],
      [["ECDSA", CODE_GREEN, true], [" P-384       ", CODE_FG], ["@ 0x4d04c7", CODE_DIM]],
      [["PBKDF2", CODE_GREEN, true], [" SHA-256 ×600000", CODE_FG]],
    ], rx, y + 0.45, pw, ph, { fontSize: 15, gap: 5 });
    tb(s, "parameters, and the call site that uses each", { x: rx, y: y + 0.45 + ph + 0.08, w: pw, h: 0.32, fontSize: 14, color: MUTED, align: "center" });
    arrowR(s, lx + pw + 0.25, y + 0.45 + ph / 2, rx - lx - pw - 0.5, PETROL);
    tb(s, "this work", { x: lx + pw, y: y + 0.45 + ph / 2 - 0.4, w: rx - lx - pw, h: 0.3, fontSize: 14, bold: true, color: PETROL, align: "center" });
    // two consequences
    const cy = 4.55;
    [[IC.key, "RSA-2048 and RSA-4096", "are different migration tasks"], [IC.shield, "A service that “uses TLS”", "may or may not already offer the hybrid group X25519MLKEM768"]].forEach(([ic, h, d], i) => {
      const x = M + 0.35 + i * 6.2;
      iconCircle(s, ic, x, cy, 0.62);
      tb(s, [{ text: h, options: { bold: true, breakLine: true } }, { text: d, options: { color: MUTED } }], { x: x + 0.8, y: cy - 0.02, w: 5.1, h: 0.75, fontSize: 15, valign: "middle" });
    });
    takeaway(s, "The parameters decide the migration work", 5.65);
    source(s, "Right panel: real deep-scan output for test program p01_constants (go1.24.6, linux/amd64, stripped with -s -w).", 6.3);
    s.addNotes(
      "A CBOM lists each algorithm together with its parameters, because the parameters decide the migration work.\n" +
      "Left: what presence-only tools give you, algorithm names. Right: what a migration plan needs, and this is real output from our scanner on a stripped binary: RSA with 3072-bit keys at this call site, ECDSA on P-384, PBKDF2 with SHA-256 and 600 000 iterations.\n" +
      "RSA-2048 and RSA-4096 are different tasks. A service that 'uses TLS' may already offer the hybrid group X25519MLKEM768, or may not; the name alone does not say."
    );
  }

  // =============== 3. Why Go is hard ===============
  {
    const s = content("Go binaries are among the hardest to inventory", "Problem",
      "Much deployed software exists only as binaries; Go adds three obstacles");
    const obs = [
      [IC.cubes, "Static linking", "Every crypto package, including third-party ones, is linked into one file"],
      [IC.eraser, "Stripped", "Release builds use -s -w, which removes the symbol table and DWARF"],
      [IC.chip, "Register arguments", "Arguments travel in CPU registers, so a key size is a register value at a call"],
    ];
    obs.forEach(([ic, h, d], i) => {
      const y = 1.6 + i * 1.32;
      iconCircle(s, ic, M + 0.1, y, 0.72);
      tb(s, h, { x: M + 1.05, y: y - 0.02, w: 5.0, h: 0.38, fontSize: 19, bold: true });
      tb(s, d, { x: M + 1.05, y: y + 0.38, w: 5.0, h: 0.72, fontSize: 15 });
    });
    tb(s, [{ text: "Studied: ", options: { bold: true } }, { text: "kubectl, Terraform, Caddy, Helm, MinIO mc" }], { x: M, y: 5.75, w: 6, h: 0.35, fontSize: 14, color: MUTED });
    const bx = 7.75, bw = 2.15, dx = bx + bw + 0.2, dw = R - dx;
    tb(s, "A stripped Go binary (ELF)", { x: bx, y: 1.45, w: 4, h: 0.38, fontSize: 16, bold: true });
    const secs = [
      [1, ".gopclntab", "function names, kept for stack traces"],
      [2, ".go.buildinfo", "toolchain, modules, GODEBUG"],
      [3, ".rodata, .data", "constant tables"],
      [4, ".text", "all code, including every crypto package"],
      [0, ".symtab, .strtab", "removed by -s"],
      [0, ".debug_* (DWARF)", "removed by -w"],
    ];
    secs.forEach(([n, sec, d], i) => {
      const y = 1.95 + i * 0.62, gone = n === 0;
      s.addShape(pres.shapes.RECTANGLE, { x: bx, y, w: bw, h: 0.5, fill: { color: gone ? "FFFFFF" : TINT }, line: gone ? { color: RED, width: 1, dashType: "dash" } : { color: PETROL, width: 1 } });
      tb(s, sec, { x: bx, y, w: bw, h: 0.5, fontFace: MONO, fontSize: 13, bold: !gone, color: gone ? RED : INK, align: "center", valign: "middle" });
      if (n) num(s, n, bx - 0.45, y + 0.09, 0.32);
      tb(s, d, { x: dx, y, w: dw, h: 0.5, fontSize: 13.5, italic: gone, color: gone ? RED : INK, valign: "middle" });
    });
    tb(s, "Lane", { x: bx - 0.62, y: 1.6, w: 0.55, h: 0.3, fontSize: 11, bold: true, color: PETROL, align: "center", valign: "bottom" });
    tb(s, [{ text: "Everything -s -w leaves is read by one of our scanner's lanes", options: { bold: true, color: PETROL } }], { x: bx - 0.6, y: 5.75, w: R - bx + 0.6, h: 0.35, fontSize: 13.5 });
    s.addNotes(
      "Infrastructure tools such as kubectl, Terraform, Caddy and Helm are written in Go and shipped as binaries; often there is no source to scan.\n" +
      "One: every crypto package, including third-party ones, is linked into one file. Two: release builds are stripped with -s -w; the right side shows what that removes, in red, and what it leaves. Three: arguments are passed in registers, so a key size is a register value at a call.\n" +
      "The numbers on the right are the scanner lanes that read each surviving section; that is the idea of the approach.\n" +
      "[If useful: measured on one test binary, .gopclntab is 32 percent of the stripped file, 884 KB of function names.]"
    );
  }

  // =============== 4. Gap ===============
  {
    const s = content("Existing binary tools stop at presence", "Problem", "None of them recovers parameters from a stripped Go binary");
    const v = (t, c) => ({ text: t, options: { bold: true, color: c } });
    const rows = [
      ["Tool", "Input", "Method", "What it reports", "Parameters"],
      ["signsrch", "Binaries", "Byte-signature search for known constant tables", "Crypto constants", v("No", RED)],
      ["capa;  Gröbert et al.", "Binaries", "Rule and heuristic matching on constants and code patterns", "Constants and API patterns", v("No", RED)],
      ["cve-bin-tool", "Binaries", "Version-string matching against known library releases", "Library versions", v("No", RED)],
      ["GoReSym", "Go binaries", "Parses Go runtime metadata (pclntab, moduledata)", "Function names, not interpreted", v("No", RED)],
      ["CBOMkit-theia", "Images, file systems", "Parses certificate and key files", "Certificates and keys", v("Stored keys only", ORANGE_D)],
      ["sonar-cryptography", "Source code", "Rules over the source code's syntax tree", "Algorithms and parameters", v("Source only", ORANGE_D)],
      ["This work", "Stripped Go binaries", "Go metadata + constant signatures + call-site data flow (Ghidra, Go register ABI)", "Algorithms, parameters, call sites", v("Yes", GREEN)],
    ];
    table(s, M, 1.55, [2.3, 1.85, 4.0, 2.4, 1.58], rows, { rowH: 0.6, highlight: 6, fontSize: 13, headSize: 14, colOpts: { 2: { fontSize: 12, color: MUTED } } });
    source(s, "Sources: signsrch 0.1.7 (Auriemma); capa, GoReSym (Mandiant); Gröbert, Willems, Holz, RAID 2011; cve-bin-tool (Intel); CBOMkit-theia, sonar-cryptography (PQCA)", 6.3);
    s.addNotes(
      "signsrch and capa, following Gröbert et al. at RAID 2011, match constants and API patterns: they say AES is present, not with which key.\n" +
      "cve-bin-tool identifies library versions. GoReSym recovers Go symbol names but does not interpret them as cryptography.\n" +
      "CBOMkit-theia inventories certificates and keys stored in images, not what the code calls. PQCA's sonar-cryptography recovers parameters, but only from source code.\n" +
      "The Method column is the difference: every other binary tool matches signatures or parses metadata; none follows a value into a crypto call. We add call-site data flow under Go's register ABI.\n" +
      "Our work fills the last row: parameters, from stripped Go binaries, at the call site."
    );
  }

  // =============== 5. Architecture ===============
  pres.addSection({ title: "Method" });
  {
    const s = content("Our scanner: five lanes, one correlator, one CBOM", "Method");
    // assets/fig_arch_slide5.drawio (made by make_arch_drawio.py), exported as PDF with draw.io desktop and rasterised at 400 dpi
    const iw = 12.5, ih = iw * 1934 / 4590;
    s.addImage({ path: A("fig_arch_slide5.png"), x: (W - iw) / 2, y: 1.28, w: iw, h: ih, altText: "Scanner architecture: a Go binary is read by five lanes (pclntab, build info, .rodata/.data, .text, crypto call sites), each with its analysis and knowledge base, fused by the correlator into a CycloneDX CBOM", objectName: "Architecture figure" });
    s.addNotes(
      "Each lane reads a different part of the file, so stripping or obfuscation that removes one kind of evidence leaves the others.\n" +
      "Lane 1 reads function names from pclntab. Lane 2 reads the embedded build information. Lane 3 matches constant tables in the data sections. Lane 4 matches constants inside instructions. Lane 5, highlighted in orange, is the aggressive mode: the Ghidra deep scan that recovers parameters at call sites; it is opt-in with --ghidra.\n" +
      "The correlator merges all evidence into one entry per algorithm, sets confidence, grades usage and records blind spots. The output is a CycloneDX 1.6 or 1.7 CBOM."
    );
  }

  // =============== 6. Four lanes ===============
  {
    const s = content("Lanes 1–4: four kinds of evidence that survive stripping", "Method",
      "Each lane reads one part of the binary with its own knowledge base");
    const lanes = [
      ["Function names", ".gopclntab", [[["crypto/rsa.GenerateKey", CODE_GREEN], ["        → RSA", CODE_GOLD]], [["crypto/internal/fips140/mlkem…", CODE_GREEN], [" → ML-KEM", CODE_GOLD]]],
        [["Kept for stack traces: ", true], ["-s -w leaves them"]],
        [["278 packages + 54 functions: ", true], ["48 third-party repos; Go 1.15–1.27"]]],
      ["Build information", ".go.buildinfo", [[["go1.24 or later", CODE_FG], ["   → X25519MLKEM768 by default", CODE_GREEN]], [["GODEBUG=tlsmlkem=0", CODE_FG], ["  → hybrid group removed", CODE_RED]]],
        [["Release resolver: ", true], ["toolchain → default TLS groups, from Go's source"]],
        [["Overrides applied last: ", true], ["GODEBUG settings embedded in the binary"]]],
      ["Data constants", ".rodata  .data", [[["63 7c 77 7b f2 6b 6f c5 …", CODE_FG], ["  → AES S-box", CODE_GOLD]], [["ML-KEM ζ table, curve params, OIDs", CODE_DIM]]],
        [["YARA + exact tables: ", true], ["S-boxes, curves, ML-KEM ζ, OIDs"]],
        [["Cannot be renamed away: ", true], ["survive stripping and obfuscation"]]],
      ["Instruction operands", ".text", [[["MOVL $0xd76aa478, …", CODE_FG], ["   → MD5", CODE_GOLD]], [["SHA-1 / SHA-2 round constants", CODE_DIM]]],
        [["Capstone, per function: ", true], ["constants used as immediates"]],
        [["32 KiB overlapping windows: ", true], ["no part of .text is skipped"]]],
    ];
    const tw = (CW - 0.4) / 2, th = 2.38;
    lanes.forEach(([name, reads, code, b1, b2], i) => {
      const x = M + (i % 2) * (tw + 0.4), y = 1.5 + Math.floor(i / 2) * (th + 0.22);
      card(s, x, y, tw, th, FAINT);
      num(s, i + 1, x + 0.22, y + 0.17, 0.42);
      tb(s, [{ text: name + "  ", options: { bold: true, color: INK } }, { text: reads, options: { fontFace: MONO, fontSize: 13, color: MUTED } }], { x: x + 0.78, y: y + 0.15, w: tw - 1.0, h: 0.46, fontSize: 18, valign: "middle" });
      codePanel(s, code, x + 0.22, y + 0.72, tw - 0.44, 0.78, { fontSize: 12.5 });
      const bl = [b1, b2].map((b, k) => ({ text: b.map(([t, bold]) => t).join(""), options: { bullet: true, breakLine: k === 0 } }));
      // bullets with bold lead-in
      const runs = [];
      [b1, b2].forEach((b, k) => b.forEach(([t, bold], j) => runs.push({ text: t, options: Object.assign({ bold: !!bold }, j === 0 ? { bullet: true } : {}, j === b.length - 1 && k === 0 ? { breakLine: true } : {}) })));
      tb(s, runs, { x: x + 0.22, y: y + 1.6, w: tw - 0.44, h: 0.72, fontSize: 13, color: INK, paraSpaceAfter: 2 });
    });
    s.addNotes(
      "Lane 1. Every function name in pclntab carries its import path, as in crypto/rsa.GenerateKey. We map the longest matching prefix: 278 packages, including 48 third-party repositories such as CIRCL, Tink and the SM2/3/4 libraries, plus 54 function-level entries that separate, for instance, AES-GCM from AES-CBC. Go 1.24 moved implementations into crypto/internal/fips140, which hides them from tools keyed on public packages; a test over Go 1.15 to 1.27 keeps the table complete.\n" +
      "Lane 2. Go embeds the toolchain version and GODEBUG settings. X25519MLKEM768 is offered by default from go1.24. A resolver generated from Go's source maps the toolchain to its defaults, then applies overrides such as tlsmlkem=0.\n" +
      "Lane 3. Lookup tables cannot be renamed away: S-boxes like these AES bytes, curve parameters, ML-KEM zeta tables, DER-encoded OIDs.\n" +
      "Lane 4. Some constants live inside instructions: 0xd76aa478 is the first entry of MD5's sine table. Code that no unwind entry delimits, most of a Go binary, is scanned in overlapping 32 KiB windows."
    );
  }

  // =============== 7. Correlator ===============
  {
    const s = content("The correlator: one entry per algorithm, usage graded", "Method",
      "Real output for test program p01_constants (go1.24.6, linux/amd64, stripped), with the deep scan on");
    // confidences from `cbom-scan --ghidra --format internal` on this binary (2026-11-25)
    const CONF = { sha: "very high", aes: "very high", rsa: "high", ecdsa: "high", mlkem: "medium", md5: "medium" };
    const dotc = (on, col) => ({ draw: (sl, x, y, w, h) => on ? sl.addShape(pres.shapes.OVAL, { x: x + w / 2 - 0.1, y: y + h / 2 - 0.1, w: 0.2, h: 0.2, fill: { color: col || PETROL }, line: { type: "none" } }) : tb(sl, "–", { x, y, w, h, align: "center", valign: "middle", color: GREY, fontSize: 14 }) });
    const use = (u) => ({ text: u, options: { bold: true, color: u === "called" ? GREEN : STEEL } });
    const conf = (c) => ({ text: c, options: { bold: true, color: c === "very high" ? GREEN : c === "high" ? PETROL : MUTED } });
    const hd = (a, b) => [{ text: a, options: { breakLine: true } }, { text: b, options: { fontSize: 10.5, bold: false } }];
    const src = (t) => ({ text: t, options: { fontSize: 11.5, color: INK } });
    const rows = [
      ["Algorithm", hd("Function names", "lane 1, .gopclntab"), hd("Data constants", "lane 3, .rodata"), hd("Instr. constants", "lane 4, .text"), hd("Call sites", "lane 5, Ghidra"),
        hd("Sources", "what each lane actually found"), hd("Usage", "correlator"), hd("Confidence", "correlator, last")],
      ["SHA-256", dotc(1), dotc(1), dotc(1), dotc(1, ORANGE), src("crypto/sha256 · K table · 64/64 round constants · Sum256 call"), use("called"), conf(CONF.sha)],
      ["AES", dotc(1), dotc(1), dotc(0), dotc(1, ORANGE), src("crypto/aes · S-box · NewCipher call, 32-byte key, GCM"), use("called"), conf(CONF.aes)],
      ["RSA", dotc(1), dotc(0), dotc(0), dotc(1, ORANGE), src("crypto/rsa · GenerateKey call, 3072 bits"), use("called"), conf(CONF.rsa)],
      ["ECDSA", dotc(1), dotc(0), dotc(0), dotc(1, ORANGE), src("crypto/ecdsa · GenerateKey call, P-384"), use("called"), conf(CONF.ecdsa)],
      ["ML-KEM", dotc(1), dotc(1), dotc(0), dotc(0), src("fips140/mlkem (via crypto/tls) · ζ table"), use("linked"), conf(CONF.mlkem)],
      ["MD5", dotc(1), dotc(0), dotc(1), dotc(0), src("crypto/md5 · 64/64 sine-table constants"), use("linked"), conf(CONF.md5)],
    ];
    const end = table(s, M, 1.5, [1.1, 1.4, 1.25, 1.35, 1.15, 3.25, 1.05, 1.58], rows, { rowH: 0.52, headH: 0.7, headSize: 12, fontSize: 14, colOpts: { 0: { bold: true } } });
    const ex = [
      ["Usage", ": linked = the package's code is in the binary; called = the deep scan found a call to it"],
      ["Confidence", ": a found call makes usage \"called\" (start: high); each further name or constant lane that agrees raises it (SHA-256, AES: very high)"],
    ];
    tb(s, ex.flatMap(([a, b], i) => [{ text: a, options: { bold: true, color: PETROL } }, { text: b, options: { breakLine: i === 0 } }]), { x: M, y: end + 0.15, w: CW, h: 0.62, fontSize: 13, color: INK, paraSpaceAfter: 2 });
    tb(s, [
      { text: "34", options: { bold: true, color: PETROL } }, { text: " entries from the static lanes   ·   only " },
      { text: "7", options: { bold: true, color: GREEN } }, { text: " algorithms are actually called; the rest are linked by Go's standard library" },
    ], { x: M, y: end + 0.85, w: CW, h: 0.35, fontSize: 14.5, align: "center", color: INK });
    source(s, "Source file: crypto-bench/studies/goparams/out/findings/p01_constants__go1.24.6__linux-amd64-stripped.json (cbom-scan --ghidra)", end + 1.25);
    s.addNotes(
      "This is real output for one stripped test binary. Each column is a lane; a dot means that lane found evidence, and the Sources column says what exactly it found.\n" +
      "SHA-256 is seen four ways: the crypto/sha256 function names, its K constant table in read-only data, its 64 round constants inside the compiled code, and a call to sha256.Sum256 found by the deep scan.\n" +
      "The correlator then works left to right: it merges the evidence into one entry, grades usage, linked or called, and finally sets confidence. A found call makes usage 'called', which starts at high; every further name or constant lane that agrees raises it, so SHA-256 and AES reach very high, while RSA and ECDSA, found by names alone, stay high.\n" +
      "The static lanes give 34 entries, but only 7 algorithms are actually called. ML-KEM is linked because go1.24's TLS stack brings it along; MD5 is linked by the standard library. The program never calls them, and the CBOM says so.\n" +
      "Anything not analysed, such as parameters when the deep scan is off, is written as a coverage flag, so the absence of a finding is never confused with the absence of analysis."
    );
  }

  // =============== 8. Deep scan figure ===============
  {
    const s = content("Deep scan: one RSA key, from machine code to the CBOM", "Method",
      "Lane 5 (--ghidra) on p01_constants (go1.24.6, linux/amd64, stripped); addresses and values are real output");
    // six panels in reading order (left to right, then the second row); the value 0xc00 = 3072 is gold throughout
    const pw = 3.8, pg = 0.32, px0 = (W - (3 * pw + 2 * pg)) / 2, ph = 2.2, ry = [1.42, 3.84];
    const PX = [0, 1, 2].map((i) => px0 + i * (pw + pg));
    const SAND = "F8EEDB", G = CODE_GOLD;
    const cx = (i) => PX[i % 3] + 0.15, cw = pw - 0.3;
    const cy = (i) => ry[Math.floor(i / 3)] + 0.68;   // top of each panel's content
    const panel = (i, title, kind, desc) => {
      const x = PX[i % 3], y = ry[Math.floor(i / 3)];
      box(s, x, y, pw, ph, "FFFFFF", { color: ORANGE, width: 1.25, dashType: "dash" });
      num(s, i + 1, x + 0.12, y + 0.1, 0.32, ORANGE);
      tb(s, title, { x: x + 0.52, y: y + 0.06, w: pw - 0.6, h: 0.38, fontSize: 14.5, bold: true, color: PETROL, valign: "middle" });
      tb(s, kind, { x: x + 0.52, y: y + 0.4, w: pw - 0.6, h: 0.24, fontSize: 11, italic: true, color: ORANGE_D, valign: "middle" });
      tb(s, desc, { x: x + 0.15, y: y + 1.7, w: cw, h: 0.46, fontSize: 11, color: INK, valign: "middle" });
    };
    panel(0, "Pick functions to decompile", "function table (.gopclntab)",
      "Stripped, yet .gopclntab still names every function. Only callers of crypto APIs are decompiled.");
    panel(1, "Read the call site", "machine code (x86-64 disassembly)",
      "Go passes arguments in registers; the constant 0xc00 = 3072 sits in the instruction itself.");
    panel(2, "Map registers to arguments", "Ghidra P-code + Go's register ABI",
      "random is an interface (2 words: AX, BX), so bits is the next register: CX.");
    panel(3, "Resolve the value", "fact line written by our Ghidra script",
      "CX is traced back to a constant. random needs no value: left empty, never guessed.");
    panel(4, "Apply the rule", "declarative rule (TOML, from PQCA)",
      "The rule says which argument holds which parameter, in which unit.");
    panel(5, "Link the key", "data flow between calls",
      "The key from GenerateKey flows into SignPSS, so the signature inherits 3072 bits.");
    // 1: function table
    codePanel(s, [[["0x4bffe0  "], ["crypto/rsa.GenerateKey", CODE_GREEN]], [["0x4d03c0  main.main  "], ["calls it", G, true]], [["other functions: skipped", CODE_DIM]]], cx(0), cy(0), cw, 0.98, { fontSize: 10.5, gap: 2 });
    // 2: machine code
    codePanel(s, [[["mov rax,[0x6aae90] "], ["; rand.Reader", CODE_DIM]], [["mov rbx,[0x6aae98] "], ["; rand.Reader", CODE_DIM]], [["mov ecx,"], ["0xc00", G, true]], [["call 0x4bffe0 "], ["; GenerateKey", CODE_GREEN]]], cx(1), cy(1), cw, 0.98, { fontSize: 10.5, gap: 0 });
    // 3: registers -> arguments
    rect(s, { x: cx(2), y: cy(2), w: cw, h: 0.98, fill: { color: CODE_BG } });
    tb(s, [{ text: "CALL 0x4bffe0(PIECE(RBX,RAX), " }, { text: "RCX", options: { color: G, bold: true } }, { text: ")" }], { x: cx(2) + 0.12, y: cy(2) + 0.04, w: cw - 0.2, h: 0.26, fontFace: MONO, fontSize: 10.5, color: CODE_FG, valign: "middle" });
    const reg = (r, y, f, txt) => {
      box(s, cx(2) + 0.12, y, 0.62, 0.27, f);
      tb(s, r, { x: cx(2) + 0.12, y, w: 0.62, h: 0.27, fontFace: MONO, fontSize: 10.5, bold: true, color: "FFFFFF", align: "center", valign: "middle" });
      tb(s, txt, { x: cx(2) + 0.84, y, w: cw - 0.95, h: 0.27, fontSize: 11, color: CODE_FG, valign: "middle" });
    };
    reg("AX+BX", cy(2) + 0.35, PETROL, [{ text: "→ arg 1 " }, { text: "random", options: { bold: true } }, { text: "  (io.Reader)", options: { color: CODE_DIM } }]);
    reg("CX", cy(2) + 0.66, ORANGE, [{ text: "→ arg 2 " }, { text: "bits", options: { bold: true } }, { text: " = " }, { text: "0xc00", options: { color: G, bold: true, fontFace: MONO } }]);
    // 4: resolved fact
    codePanel(s, [[["RCX ← COPY 0xc00 → "], ["int 3072", G, true]], [["caller main.main @ 0x4d03f0", CODE_DIM]], [["callee crypto/rsa.GenerateKey", CODE_DIM]], [["args: [ [], [{int: "], ["3072", G, true], ["}] ]"]]], cx(3), cy(3), cw, 0.98, { fontSize: 10.5, gap: 0 });
    // 5: rule
    box(s, cx(4), cy(4), cw, 0.98, SAND);
    tb(s, [{ text: "pqca.go.rsa.generate_key", options: { bold: true, breakLine: true } }, { text: "arg   = 2", options: { breakLine: true } }, { text: "field = key_size", options: { breakLine: true } }, { text: "unit  = bits" }], { x: cx(4) + 0.25, y: cy(4), w: cw - 0.4, h: 0.98, fontFace: MONO, fontSize: 10.5, valign: "middle" });
    tb(s, [{ text: "→ ", options: { color: MUTED } }, { text: "RSA, 3072 bits", options: { bold: true, color: GREEN } }], { x: cx(4) + 1.9, y: cy(4) + 0.33, w: cw - 1.95, h: 0.32, fontSize: 12.5, valign: "middle" });
    // 6: link
    codePanel(s, [[["0x4d0480  SignPSS(r, "], ["key", G, true], [", 5, d)"]], [["key ← GenerateKey → "], ["3072", G, true]], [["hash 5 → "], ["SHA-256", CODE_GREEN, true]]], cx(5), cy(5), cw, 0.98, { fontSize: 10.5, gap: 2 });
    // one flow: 1 → 2 → 3, down, 4 → 5 → 6, down to the CBOM
    [0, 1].forEach((r) => [0, 1].forEach((i) => arrowR(s, PX[i] + pw + 0.03, ry[r] + ph / 2, pg - 0.06, ORANGE)));
    const c3 = PX[2] + pw / 2, c1 = PX[0] + pw / 2, midY = ry[0] + ph + 0.11;
    s.addShape(pres.shapes.LINE, { x: c3, y: ry[0] + ph, w: 0, h: 0.11, line: { color: ORANGE, width: 1.5 } });
    s.addShape(pres.shapes.LINE, { x: c1, y: midY, w: c3 - c1, h: 0, line: { color: ORANGE, width: 1.5 } });
    varrow(s, c1, midY, ry[1] - midY, ORANGE);
    const cbY = ry[1] + ph + 0.14;
    varrow(s, c3, ry[1] + ph, 0.14, ORANGE);
    box(s, px0, cbY, 3 * pw + 2 * pg, 0.44, PETROL);
    tb(s, [{ text: "CBOM", options: { bold: true } }, { text: "     RSA keygen, " }, { text: "3072 bits", options: { bold: true, color: G } }, { text: ", main.main @ 0x4d03f0     ·     RSA-PSS, SHA-256, same key, main.main @ 0x4d0480" }],
      { x: px0, y: cbY, w: 3 * pw + 2 * pg, h: 0.44, fontSize: 13.5, color: "FFFFFF", align: "center", valign: "middle" });
    s.addNotes(
      "We follow one RSA key from the source line rsa.GenerateKey(rand.Reader, 3072) through the deep scan; every address and value on this slide is real output for this stripped binary. Follow the gold value.\n" +
      "1. The binary is stripped, but Go keeps its function table, .gopclntab, so 0x4bffe0 is crypto/rsa.GenerateKey and 0x4d03c0 is main.main. Only functions that call crypto APIs are decompiled.\n" +
      "2. In the machine code, main.main loads the two words of rand.Reader into RAX and RBX, puts 0xc00, which is 3072, into ECX, and calls 0x4bffe0.\n" +
      "3. Ghidra applies Go's register ABI to GenerateKey's signature. random is an interface, two words, so it takes AX and BX; bits is the next register, CX. P-code shown simplified.\n" +
      "4. Our Ghidra script traces CX back to the constant and writes a fact line: caller, callee, address, and int 3072 for argument 2. random gets no value, and nothing is guessed.\n" +
      "5. A declarative rule, taken from PQCA's sonar-cryptography, says argument 2 of GenerateKey is the key size in bits.\n" +
      "6. The key GenerateKey returns is passed to SignPSS at 0x4d0480, so that signature inherits 3072 bits; its hash argument, crypto.Hash 5, decodes to SHA-256. Both end up as CBOM entries with their call sites."
    );
  }

  // =============== 9. Why values can be trusted ===============
  {
    const s = content("Why the recovered values can be trusted", "Method", "How 0xC00 in register CX becomes RSA-3072, and why nothing is guessed");
    // pipeline: code -> registers -> rule -> cbom; a label above each box says what it shows
    const y = 1.78, h = 1.9;
    codePanel(s, [
      [["MOVQ ", CODE_DIM], ["rand.Reader, AX", CODE_FG]],
      [["MOVQ ", CODE_DIM], ["rand.Reader+8, BX", CODE_FG]],
      [["MOVL ", CODE_DIM], ["$0xC00, CX", CODE_GOLD, true]],
      [["CALL ", CODE_DIM], ["rsa.GenerateKey", CODE_GREEN]],
    ], M, y, 3.3, h, { fontSize: 14, gap: 6 });
    arrowR(s, M + 3.4, y + h / 2, 0.45);
    const rx = M + 3.95;
    const reg = (r, x, yy, f) => { rect(s, { x, y: yy, w: 0.52, h: 0.4, fill: { color: f } }); tb(s, r, { x, y: yy, w: 0.52, h: 0.4, fontFace: MONO, bold: true, fontSize: 13, color: "FFFFFF", align: "center", valign: "middle" }); };
    rect(s, { x: rx, y, w: 3.05, h, fill: { color: FAINT } });
    reg("AX", rx + 0.2, y + 0.3, PETROL); reg("BX", rx + 0.78, y + 0.3, PETROL);
    tb(s, [{ text: "arg 1 random", options: { bold: true, breakLine: true } }, { text: "interface: type + data", options: { color: MUTED, fontSize: 11.5 } }], { x: rx + 1.4, y: y + 0.22, w: 1.6, h: 0.6, fontSize: 13 });
    reg("CX", rx + 0.2, y + 1.15, ORANGE);
    tb(s, [{ text: "arg 2 bits", options: { bold: true, breakLine: true } }, { text: "0xC00 = 3072", options: { color: ORANGE_D, bold: true, fontFace: MONO } }], { x: rx + 0.85, y: y + 1.07, w: 2.1, h: 0.6, fontSize: 13 });
    arrowR(s, rx + 3.1, y + h / 2, 0.45);
    const kx = rx + 3.6;
    rect(s, { x: kx, y, w: 2.55, h, fill: { color: "F8EEDB" } });
    tb(s, [
      { text: "api   ", options: { color: MUTED } }, { text: "rsa.generate_key", options: { bold: true, breakLine: true } },
      { text: "arg   ", options: { color: MUTED } }, { text: "2", options: { bold: true, breakLine: true } },
      { text: "field ", options: { color: MUTED } }, { text: "key_size", options: { bold: true, breakLine: true } },
      { text: "unit  ", options: { color: MUTED } }, { text: "bits", options: { bold: true } },
    ], { x: kx + 0.2, y, w: 2.3, h, fontFace: MONO, fontSize: 13, valign: "middle", paraSpaceAfter: 4 });
    arrowR(s, kx + 2.6, y + h / 2, 0.45);
    const ex = kx + 3.1;
    [[M, 3.3, "Assembly code of the call in main.main"], [rx, 3.05, "Registers → arguments (Go register ABI)"], [kx, 2.55, "Our rule for rsa.GenerateKey"], [ex, R - ex + 0.3, "Output: CBOM entry"]]
      .forEach(([lx, lw, t]) => tb(s, t, { x: lx, y: y - 0.36, w: lw, h: 0.3, fontSize: 12, italic: true, bold: true, color: ORANGE_D, valign: "middle" }));
    rect(s, { x: ex, y, w: R - ex, h, fill: { color: PETROL } });
    tb(s, [{ text: "CBOM", options: { fontSize: 12, color: STEEL_T, breakLine: true } }, { text: "RSA", options: { fontSize: 24, bold: true, breakLine: true } }, { text: "3072 bits", options: { fontSize: 16, bold: true, breakLine: true } }, { text: "called, main.main", options: { fontSize: 12, color: STEEL_T } }], { x: ex + 0.2, y, w: R - ex - 0.3, h, color: "FFFFFF", valign: "middle" });
    // three reasons
    const why = [
      [1, "Go's register ABI", "Values are rebuilt from argument registers: an interface takes two (type, data), a slice three (pointer, length, capacity)"],
      [2, "Declarative rules", "API, argument, field, unit, decoder. 98 generated from PQCA's sonar-cryptography, 22 for gaps we measured; 68% of parameter-choosing Go APIs covered"],
      [3, "No guessing", "A key inherits the size of the call that made it; a value that cannot be pinned down stays a set of candidates"],
    ];
    const ww = (CW - 0.6) / 3;
    why.forEach(([n, h2, d], i) => {
      const x = M + i * (ww + 0.3);
      card(s, x, 3.95, ww, 2.1, FAINT);
      num(s, n, x + 0.22, 4.12, 0.4, ORANGE);
      tb(s, h2, { x: x + 0.75, y: 4.1, w: ww - 0.9, h: 0.44, fontSize: 17, bold: true, valign: "middle" });
      tb(s, d, { x: x + 0.22, y: 4.65, w: ww - 0.44, h: 1.3, fontSize: 13.5, color: MUTED });
    });
    takeaway(s, "Unsure values stay candidates, never guessed: 0 of 264 parameters wrong", 6.35);
    s.addNotes(
      "Here is the core step. Go's register ABI passes arguments in AX, BX, CX and so on, and multi-word values take several registers: an interface takes two, a slice three. The random source, an interface, is in AX and BX. The second argument, bits, is in CX: 0xC00, which is 3072.\n" +
      "A declarative rule says: for rsa.GenerateKey, argument 2 sets the key size, in bits. 98 of our 120 rules are generated from PQCA's sonar-cryptography at a pinned commit, 22 cover gaps we measured such as TLS CurvePreferences, signature hashes and hkdf.Key; they cover 68 percent of the Go APIs that choose a parameter.\n" +
      "And the scanner never guesses: unresolved values stay candidate sets. That is why none of the 264 known values is wrong."
    );
  }

  // =============== 10. Results: parameters ===============
  pres.addSection({ title: "Results" });
  {
    const s = content("Parameter recovery: 87% exact, none wrong", "Results",
      "4 test programs with known parameters, each built 8 ways: 264 values whose right answer we know");
    const tiles = [["230 / 264", "recovered exactly (87%)", GREEN], ["0", "reported wrong", INK], ["8", "kept as a short candidate set (OAEP hash)", ORANGE_D], ["24 / 24", "chosen at run time: API named, no value invented", PETROL]];
    const tw = (CW - 0.9) / 4;
    tiles.forEach(([n, l, c], i) => {
      const x = M + i * (tw + 0.3);
      card(s, x, 1.55, tw, 1.3, "FFFFFF");
      tb(s, n, { x, y: 1.62, w: tw, h: 0.72, fontSize: 36, bold: true, color: c, align: "center", valign: "middle" });
      tb(s, l, { x: x + 0.1, y: 2.33, w: tw - 0.2, h: 0.45, fontSize: 13, color: MUTED, align: "center", valign: "middle" });
    });
    const cats = ["p01  constant in the call", "p02  via helper, interface, method", "p03  TLS defaults of the Go release", "p04  chosen at run time"];
    s.addChart(pres.charts.BAR, [
      { name: "Exact", labels: cats, values: [88, 88, 30, 24] },
      { name: "Candidate set", labels: cats, values: [0, 8, 0, 0] },
      { name: "Missed (flagged)", labels: cats, values: [16, 8, 2, 0] },
    ], Object.assign({
      x: M, y: 3.05, w: CW, h: 3.15, barDir: "bar", barGrouping: "stacked", barGapWidthPct: 45,
      chartColors: [GREEN, ORANGE, GREY], catAxisOrientation: "maxMin",
      showValue: true, dataLabelPosition: "ctr", dataLabelFormatCode: '[<3]"";0', dataLabelColor: "FFFFFF", dataLabelFontSize: 13, dataLabelFontBold: true,
      catAxisLabelColor: INK, catAxisLabelFontSize: 14, valAxisHidden: true, valGridLine: { style: "none" }, catGridLine: { style: "none" },
      showLegend: true, legendPos: "r", legendFontSize: 13, legendColor: INK,
      showTitle: true, title: "Known values per test program (8 builds each: go1.24.6, go1.25.3 × 4 targets)", titleFontSize: 14, titleColor: MUTED,
    }, chartText));
    s.addNotes(
      "We wrote four small Go programs whose crypto parameters are fixed in the source, so we know the right answer for every call, and built each one 8 ways: two Go releases times four targets. That gives 264 values to check.\n" +
      "230 are recovered exactly, 87 percent. 8 are kept as a candidate set: OAEP's hash, where an inlined sha256.New leaves SHA-224 or SHA-256. 26 are missed and flagged as not recovered. None is wrong.\n" +
      "p01 passes constants straight into the call; p02 moves the value through a helper, a function value, an interface or a method receiver; p03 is a TLS server that relies on the Go release's defaults; p04 decides the value at run time, where the right answer is to name the API and invent nothing, 24 of 24.\n" +
      "Zero wrong is what matters for migration: a missed value is flagged and someone looks at it; a wrong value silently sends the plan in the wrong direction."
    );
  }

  // =============== 11. Results: stripping ===============
  {
    const s = content("Stripping costs nothing", "Results", "Shipped Go binaries are stripped (-s -w) and built with many Go releases, so we measured exactly that");
    const L = ["Parameters exact\n(32 test binaries)", "Algorithms found\n(610-binary benchmark)"];
    s.addChart(pres.charts.BAR, [
      { name: "Unstripped", labels: L, values: [88, 80] },
      { name: "Stripped (-s -w)", labels: L, values: [88, 82] },
    ], Object.assign({
      x: M, y: 1.5, w: 6.4, h: 4.4, barDir: "col", barGrouping: "clustered", barGapWidthPct: 70,
      chartColors: [STEEL, PETROL], showValue: true, dataLabelPosition: "outEnd", dataLabelFormatCode: '0"%"', dataLabelColor: INK, dataLabelFontSize: 16, dataLabelFontBold: true,
      valAxisMinVal: 0, valAxisMaxVal: 100, valAxisHidden: true, valGridLine: { style: "none" }, catGridLine: { style: "none" },
      catAxisLabelColor: INK, catAxisLabelFontSize: 14, showLegend: true, legendPos: "t", legendFontSize: 14, legendColor: INK,
    }, chartText));
    const rx = M + 6.9, rw = R - rx;
    const b = { 1: { align: "right", bold: true, color: GREEN } };
    let y = table(s, rx, 1.65, [rw - 1.1, 1.1], [["Parameters exact, by target", ""], ["linux-amd64", "88%"], ["linux-amd64, stripped", "88%"], ["linux-arm64", "85%"], ["windows-amd64", "88%"]], { rowH: 0.42, headH: 0.42, fontSize: 14, colOpts: b });
    table(s, rx, y + 0.35, [rw - 1.1, 1.1], [["Algorithms found, by Go release", ""], ["go1.15  ·  go1.18  ·  go1.21  ·  go1.23", "81–82%"], ["go1.26", "85%"]], { rowH: 0.42, headH: 0.42, fontSize: 14, colOpts: b });
    takeaway(s, "Same accuracy stripped or not: -s -w drops symbols and debug info, never .gopclntab or build info, which is what we read", 6.3);
    s.addNotes(
      "Why this matters: the binaries people actually ship are stripped and built with whatever Go release was current. If accuracy dropped there, the tool would only work on lab builds.\n" +
      "Stripping removes the symbol table and debug information, where most binary tools get names. Our lanes never read them; names come from .gopclntab, which Go keeps for stack traces. So the stripped linux-amd64 build gives exactly the same 88 percent of parameters as the unstripped one; arm64 is 85.\n" +
      "Go releases change the binary: the pclntab format changed in go1.16, 1.18 and 1.20, and go1.24 moved all crypto into crypto/internal/fips140. On our benchmark of 610 Go test programs, go1.15 to 1.26, three operating systems, 82 percent of the expected algorithms are found stripped, 80 unstripped, and 81 to 85 percent per release.\n" +
      "[If asked about precision: the benchmark's answer key lists the algorithms a program uses, while a Go binary links its whole crypto stack, and we deliberately report linked algorithms, graded linked or called. Counting every linked one as a false positive gives 29 percent; that measures Go's linking, which is why usage is graded.]"
    );
  }

  // =============== 12. Results: PQ TLS ===============
  {
    const s = content("Post-quantum TLS is decided by the Go version", "Results",
      "28 release binaries of 19 programs such as kubectl, Terraform, Caddy and Helm, scanned without their source");
    // the rule, in one line
    rect(s, { x: M, y: 1.45, w: CW, h: 0.5, fill: { color: TINT } });
    tb(s, [{ text: "Go's rule: ", options: { bold: true, color: PETROL } }, { text: "built with go1.24 or later  →  TLS offers " }, { text: "X25519MLKEM768", options: { bold: true } },
      { text: " by default.     " }, { text: "Lane 2 reads the Go version from the build info.", options: { color: MUTED } }],
      { x: M + 0.2, y: 1.45, w: CW - 0.4, h: 0.5, fontSize: 14, valign: "middle" });
    const kinds = Array(19).fill(GREEN).concat([RED]).concat(Array(8).fill(GREY));
    const d = 0.5, g = 0.17, cols = 7, gy = 2.35;
    kinds.forEach((c, i) => s.addShape(pres.shapes.OVAL, { x: M + 0.15 + (i % cols) * (d + g), y: gy + Math.floor(i / cols) * (d + g), w: d, h: d, fill: { color: c }, line: { type: "none" } }));
    tb(s, "One dot per binary", { x: M + 0.15, y: gy + 2.7, w: 4, h: 0.3, fontSize: 12, italic: true, color: MUTED });
    const lx = 5.65, lw = R - lx;
    const leg = [[GREEN, "19", "built with go1.24+, so they offer X25519MLKEM768, without a single code change"], [RED, "1", "MinIO mc: go1.24+, but GODEBUG tlsmlkem=0 in its build turns it off"], [GREY, "8", "do not contain Go's TLS stack"]];
    leg.forEach(([c, n, t], i) => {
      const y = gy + i * 0.85;
      s.addShape(pres.shapes.OVAL, { x: lx, y: y + 0.08, w: 0.42, h: 0.42, fill: { color: c }, line: { type: "none" } });
      tb(s, n, { x: lx + 0.55, y, w: 0.7, h: 0.6, fontSize: 28, bold: true, color: c === GREY ? MUTED : c, valign: "middle" });
      tb(s, t, { x: lx + 1.3, y, w: lw - 1.3, h: 0.6, fontSize: 15, valign: "middle" });
    });
    tb(s, "Built with", { x: lx, y: gy + 2.65, w: 1.3, h: 0.35, fontSize: 13, bold: true, color: MUTED, valign: "middle" });
    [["go1.24", 1], ["go1.26", 11], ["go1.27", 16]].forEach(([r, n], i) => {
      const x = lx + 1.3 + i * 2.0;
      tb(s, [{ text: n + " ", options: { bold: true, color: PETROL, fontSize: 18 } }, { text: "× " + r, options: { fontFace: MONO, color: INK } }], { x, y: gy + 2.65, w: 1.9, h: 0.35, fontSize: 14, valign: "middle" });
    });
    tb(s, [{ text: "Median 41.5 algorithms per binary", options: { bold: true } }, { text: ";  76 distinct across all 28" }], { x: lx, y: gy + 3.2, w: lw, h: 0.35, fontSize: 14 });
    s.addNotes(
      "The rule: since go1.24, Go's TLS library offers the hybrid post-quantum group X25519MLKEM768 by default, unless the program sets its own list of groups. A GODEBUG setting, tlsmlkem=0, turns it off.\n" +
      "Lane 2 reads the build information Go embeds in every binary: the Go version used to build it and any GODEBUG settings. So we can tell whether a binary offers post-quantum key exchange without its source and without running it.\n" +
      "28 release binaries of 19 programs. 20 contain Go's TLS stack; 19 of those offer X25519MLKEM768, not because their developers chose it, but because they were built with go1.24 or later. MinIO's mc turns it off with GODEBUG=tlsmlkem=0. The median binary contains 41.5 algorithms; 76 distinct in total.\n" +
      "So post-quantum readiness here is decided by the build, not the source; a source-code scanner sees neither effect."
    );
  }

  // =============== 13. Results: what real programs revealed ===============
  {
    const s = content("Real programs exposed what test corpora miss", "Results", "Third-party crypto, obfuscation and cost");
    const cw = (CW - 0.4) / 2, y = 1.5, h = 4.5;
    card(s, M, y, cw, h, FAINT);
    tb(s, "Third-party crypto packages", { x: M + 0.3, y: y + 0.2, w: cw - 0.6, h: 0.4, fontSize: 18, bold: true });
    // 169 -> 2, each number with its own caption
    const c3 = (cw - 0.6) / 3, cx = (i) => M + 0.3 + i * c3;
    tb(s, "169", { x: cx(0), y: y + 0.7, w: c3, h: 0.75, fontSize: 42, bold: true, color: RED, align: "center", valign: "middle" });
    tb(s, "→", { x: cx(1), y: y + 0.7, w: c3, h: 0.75, fontSize: 36, bold: true, color: INK, align: "center", valign: "middle" });
    tb(s, "2", { x: cx(2), y: y + 0.7, w: c3, h: 0.75, fontSize: 42, bold: true, color: GREEN, align: "center", valign: "middle" });
    const cap = [["first scan:", "crypto-like packages our knowledge base did not know"], ["we added", "199 third-party packages from 48 repositories"], ["second scan:", "left, rclone's own encryption"]];
    cap.forEach(([a, b2], i) => tb(s, [{ text: a, options: { bold: true, breakLine: true } }, { text: b2 }], { x: cx(i) + 0.05, y: y + 1.45, w: c3 - 0.1, h: 0.75, fontSize: 12, color: MUTED, align: "center", valign: "top" }));
    tb(s, "Legacy algorithms revealed", { x: M + 0.3, y: y + 2.5, w: cw - 0.6, h: 0.35, fontSize: 15, bold: true });
    [["MD4", "used by NTLM (Azure NTLM package)"], ["RC4-HMAC", "used by Kerberos (rfc4757)"], ["RC2", "used by PKCS #12 (go-pkcs12)"]].forEach(([a, u], i) => {
      const yy = y + 2.95 + i * 0.5;
      rect(s, { x: M + 0.3, y: yy, w: 1.6, h: 0.42, fill: { color: RED } });
      tb(s, a, { x: M + 0.3, y: yy, w: 1.6, h: 0.42, fontSize: 13.5, bold: true, color: "FFFFFF", align: "center", valign: "middle" });
      tb(s, u, { x: M + 2.1, y: yy, w: cw - 2.3, h: 0.42, fontSize: 14, valign: "middle" });
    });
    const rx = M + cw + 0.4;
    card(s, rx, y, cw, h, FAINT);
    tb(s, "Robustness and cost", { x: rx + 0.3, y: y + 0.2, w: cw - 0.6, h: 0.4, fontSize: 18, bold: true });
    const rob = [["garble obfuscation", "14 of 32 algorithms still found (10 with -literals)", PETROL], ["cgo", "Go side and linked OpenSSL both found", PETROL], ["Name lane", "at most 13.5 s per binary (Traefik, 185 MB)", ORANGE_D], ["Deep scan", "69–454 s per binary", ORANGE_D]];
    rob.forEach(([h2, d2, c], i) => {
      const yy = y + 0.85 + i * 0.92;
      tb(s, [{ text: h2, options: { bold: true, color: c, breakLine: true } }, { text: d2, options: { color: INK } }], { x: rx + 0.3, y: yy, w: cw - 0.6, h: 0.75, fontSize: 15 });
    });
    s.addNotes(
      "On the first scan of the 28 real binaries, 169 packages looked like crypto by their names, JWT, JOSE, PKCS, Kerberos and so on, but our knowledge base had no rule for them. The scanner flags such packages instead of dropping them, which is how we noticed.\n" +
      "We then mapped the real libraries behind them: 199 third-party packages from 48 repositories, JOSE and JWT, PKCS 7, 8 and 12, Kerberos, NTLM, HPKE and others. The second scan leaves 2: rclone's own Filen and Internxt encryption layers, custom crypto correctly reported as crypto present, algorithm unknown.\n" +
      "Along the way this revealed legacy algorithms: MD4 for NTLM, RC4-HMAC for Kerberos, RC2 in PKCS 12.\n" +
      "Under garble obfuscation, 14 of 32 algorithms are still found through constants, 10 with -literals. With cgo, both the Go side and the OpenSSL side are found. Cost: the name lane takes at most 13.5 seconds per binary; the deep scan adds 69 to 454 seconds."
    );
  }

  // =============== 14. Limitations ===============
  pres.addSection({ title: "Close" });
  {
    const s = content("Limitations", "Close", "Each gap appears in the CBOM as a coverage flag, not as a silent omission");
    const lim = [
      [IC.eyeslash, "Missed values (10%)", "Three engine gaps: a tls.Config kept on the stack, ecdsa.Sign without a Ghidra signature, one arm64 store pattern", "None produces a wrong value"],
      [IC.mask, "Obfuscation (garble)", "Names are removed, so RSA, ECDSA and TLS, which have no distinctive constants, are lost", "Reported as lost; constants still find 14 of 32"],
      [IC.random, "Run-time choices", "An algorithm chosen at run time, such as a JWT's alg header, cannot be fixed statically", "Reported as present, not resolved"],
    ];
    const ww = (CW - 0.6) / 3;
    lim.forEach(([ic, h, d, ok], i) => {
      const x = M + i * (ww + 0.3);
      card(s, x, 1.6, ww, 3.65, FAINT);
      iconCircle(s, ic, x + 0.3, 1.85, 0.7, ORANGE_D);
      tb(s, h, { x: x + 0.3, y: 2.75, w: ww - 0.6, h: 0.45, fontSize: 19, bold: true });
      tb(s, d, { x: x + 0.3, y: 3.25, w: ww - 0.6, h: 1.2, fontSize: 14.5, color: MUTED });
      tb(s, ok, { x: x + 0.3, y: 4.5, w: ww - 0.6, h: 0.55, fontSize: 14.5, bold: true, color: GREEN });
    });
    takeaway(s, "Missing analysis is never reported as missing crypto", 5.65);
    s.addNotes(
      "The 26 missed parameters, about 10 percent, come from three engine gaps: a tls.Config kept on the stack, ecdsa.Sign lacking a function signature in Ghidra, and one arm64 store pattern. None produces a wrong value.\n" +
      "garble removes names, so algorithms without distinctive constants, RSA, ECDSA and TLS, are lost; the CBOM says so.\n" +
      "Algorithms chosen at run time, such as a JWT's alg header, are reported as present but not resolved."
    );
  }

  // =============== 15. Conclusion ===============
  {
    const s = content("Conclusion", "Close", "Several kinds of evidence, then call sites: the unit of work a migration plan needs");
    const bw = 5.1, y = 1.6, h = 1.0;
    rect(s, { x: M + 0.3, y, w: bw, h, fill: { color: FAINT } });
    tb(s, [{ text: "Existing tools", options: { fontSize: 12, color: MUTED, breakLine: true } }, { text: "“This binary uses RSA”", options: { fontSize: 20, bold: true } }], { x: M + 0.3, y, w: bw, h, align: "center", valign: "middle" });
    arrowR(s, M + 0.3 + bw + 0.2, y + h / 2, R - 0.3 - bw - (M + 0.3 + bw) - 0.4);
    rect(s, { x: R - 0.3 - bw, y, w: bw, h, fill: { color: PETROL } });
    tb(s, [{ text: "This work", options: { fontSize: 12, color: STEEL_T, breakLine: true } }, { text: "“RSA-3072, called from main.main”", options: { fontSize: 20, bold: true, color: "FFFFFF" } }], { x: R - 0.3 - bw, y, w: bw, h, align: "center", valign: "middle" });
    const pts = [
      ["Identification", " from four kinds of evidence that survive stripping"],
      ["Call-site parameters", " under Go's register ABI, with reusable declarative rules: 87% exact, 0 wrong"],
      ["Build-level finding:", " post-quantum TLS in Go programs is inherited from the toolchain"],
      ["CBOM output", " in CycloneDX 1.6 / 1.7 with parameters, call sites and coverage flags"],
      ["Next:", " the same lanes and rule engine for C/C++, JVM, .NET and Rust binaries"],
    ];
    const runs = [];
    pts.forEach(([b, t], i) => { runs.push({ text: b, options: { bold: true, bullet: true } }); runs.push({ text: t, options: { breakLine: i < pts.length - 1 } }); });
    tb(s, runs, { x: M + 0.5, y: 3.0, w: CW - 1.0, h: 3.0, fontSize: 18, paraSpaceAfter: 12 });
    s.addNotes(
      "Reading a Go binary through several kinds of evidence, and then through its call sites, turns 'this binary uses RSA' into 'RSA-3072, called from main.main', the unit of work a migration plan needs.\n" +
      "The scanner is Python with a Java extractor inside Ghidra and emits CycloneDX 1.6 and 1.7. We are extending the lanes and the rule engine to C/C++, JVM, .NET and Rust binaries. Thank you."
    );
  }

  // =============== 16. Thank you ===============
  {
    const s = pres.addSlide({ masterName: "DARK", sectionTitle: "Close" });
    tb(s, "Thank you", { x: M, y: 1.3, w: CW, h: 1.0, fontSize: 50, bold: true, color: "FFFFFF", align: "center" });
    tb(s, "Questions?", { x: M, y: 2.35, w: CW, h: 0.55, fontSize: 24, color: CODE_GOLD, align: "center" });
    [["Preet Raj Gupta", "preetraj@qclairvoyance.in"], ["Rajeshwari M", "rajeshwari@qclairvoyance.in"], ["Santhosh Radhai", "santhosh@qclairvoyance.in"]].forEach(([n, e], i) => {
      const y = 3.4 + i * 0.55;
      tb(s, n, { x: W / 2 - 3.6, y, w: 3.3, h: 0.45, fontSize: 18, bold: true, color: "FFFFFF", align: "right", valign: "middle" });
      tb(s, e, { x: W / 2 - 0.1, y, w: 4, h: 0.45, fontSize: 16, color: "CFE3E7", valign: "middle" });
    });
    tb(s, "QClairvoyance Quantum Labs, Hyderabad, India", { x: M, y: 5.4, w: CW, h: 0.4, fontSize: 15, color: "CFE3E7", align: "center" });
    s.addNotes("Thank you. Prepared answers are on the backup slide.");
  }

  // =============== 17. Backup: the earlier deep-scan overview (six steps) ===============
  pres.addSection({ title: "Backup" });
  {
    const s = content("Deep scan: from a call site to a CBOM entry", "Backup", "Lane 5 (--ghidra), followed for one RSA key");
    // native diagram (editable): six steps, then the CBOM entry
    const pw = 3.8, pg = 0.32, px0 = (W - (3 * pw + 2 * pg)) / 2, ph = 2.0, ry = [1.45, 3.67];
    const PX = [0, 1, 2].map((i) => px0 + i * (pw + pg));
    const SAND = "F8EEDB";
    const panel = (n, t, x, y) => {
      box(s, x, y, pw, ph, "FFFFFF", { color: ORANGE, width: 1.25, dashType: "dash" });
      num(s, n, x + 0.12, y + 0.11, 0.3, ORANGE);
      tb(s, t, { x: x + 0.52, y: y + 0.06, w: pw - 0.6, h: 0.4, fontSize: 14, bold: true, color: PETROL, valign: "middle" });
    };
    const titles = ["Select crypto callers", "Lift with Ghidra", "Map registers to arguments", "Resolve each value", "Apply a declarative rule", "Link keys, keep candidates"];
    titles.forEach((t, i) => panel(i + 1, t, PX[i % 3], ry[Math.floor(i / 3)]));
    const cx = (i) => PX[i % 3] + 0.15, cy = (r) => ry[r] + 0.52, cw = pw - 0.3;
    // 1
    codePanel(s, [[["main.main"]], [["  calls crypto/rsa.GenerateKey", CODE_GREEN]], [["main.decrypt"]], [["  calls crypto/rsa.DecryptOAEP", CODE_GREEN]], [["all other functions: skipped", CODE_DIM]]], cx(0), cy(0), cw, 1.35, { fontSize: 11, gap: 1 });
    // 2
    codePanel(s, [[["MOVQ 0x9f3a20(IP),AX"]], [["MOVQ 0x9f3a28(IP),BX"]], [["MOVL "], ["$0xC00", CODE_GOLD, true], [",CX"]], [["CALL 0x4d2e40 "], ["; rsa.GenerateKey", CODE_GREEN]], [["fact: callee, caller, address", CODE_DIM]]], cx(1), cy(0), cw, 1.35, { fontSize: 11, gap: 1 });
    // 3
    tb(s, "GenerateKey(random, bits)", { x: cx(2), y: cy(0), w: cw, h: 0.28, fontFace: MONO, fontSize: 11, color: MUTED });
    const reg3 = (r, y, f) => { box(s, cx(2), y, 0.45, 0.3, f); tb(s, r, { x: cx(2), y, w: 0.45, h: 0.3, fontFace: MONO, fontSize: 11, bold: true, color: "FFFFFF", align: "center", valign: "middle" }); };
    reg3("AX", cy(0) + 0.36, PETROL); reg3("BX", cy(0) + 0.7, PETROL);
    box(s, cx(2) + 0.55, cy(0) + 0.36, cw - 0.55, 0.64, FAINT, { color: GREY, width: 0.75 });
    tb(s, [{ text: "arg 1 ", options: {} }, { text: "random", options: { bold: true } }, { text: " = global 0x9f3a20", options: { breakLine: true } }, { text: "interface: type + data", options: { color: MUTED, fontSize: 10.5 } }], { x: cx(2) + 0.55, y: cy(0) + 0.36, w: cw - 0.55, h: 0.64, fontSize: 11.5, align: "center", valign: "middle" });
    reg3("CX", cy(0) + 1.1, ORANGE);
    box(s, cx(2) + 0.55, cy(0) + 1.1, cw - 0.55, 0.3, FAINT, { color: GREY, width: 0.75 });
    tb(s, [{ text: "arg 2 " }, { text: "bits", options: { bold: true } }, { text: " = 0xC00" }], { x: cx(2) + 0.55, y: cy(0) + 1.1, w: cw - 0.55, h: 0.3, fontSize: 11.5, align: "center", valign: "middle" });
    // 4
    [["constant", "0xC00", "3072"], ["slice length", "len(k) = 32", "AES-256"], ["inlined ctor", "sha256.Digest", "SHA-224|256"], ["struct store", "CurvePrefs", "X25519MLKEM768"]].forEach(([k, v, r], i) => {
      const y = cy(1) + i * 0.34;
      box(s, cx(3), y, 1.0, 0.31, FAINT);
      tb(s, k, { x: cx(3), y, w: 1.0, h: 0.31, fontSize: 10.5, color: MUTED, align: "center", valign: "middle" });
      box(s, cx(3) + 1.05, y, cw - 1.05, 0.31, "FFFFFF", { color: GREY, width: 0.75 });
      tb(s, [{ text: v + "  → ", options: { color: MUTED } }, { text: r, options: { bold: true, color: GREEN } }], { x: cx(3) + 1.1, y, w: cw - 1.15, h: 0.31, fontFace: MONO, fontSize: 10, valign: "middle" });
    });
    // 5
    box(s, cx(4), cy(1), cw, 0.86, SAND);
    tb(s, [{ text: "rsa.generate_key", options: { breakLine: true } }, { text: "arg   = 2", options: { breakLine: true } }, { text: "field = key_size", options: { breakLine: true } }, { text: "unit  = bits" }], { x: cx(4) + 0.6, y: cy(1), w: cw - 0.8, h: 0.86, fontFace: MONO, fontSize: 11, valign: "middle" });
    tb(s, [{ text: "120 rules: ", options: { bold: true } }, { text: "98 from PQCA, 22 ours; checked against Go's API listings" }], { x: cx(4), y: cy(1) + 0.92, w: cw, h: 0.48, fontSize: 11, color: MUTED, align: "center", valign: "middle" });
    // 6
    codePanel(s, [[["k = GenerateKey(r, 3072)"]], [["DecryptOAEP(h, k, ...)"]], [["key_size 3072, linked", CODE_GREEN, true]]], cx(5), cy(1), cw, 0.78, { fontSize: 11, gap: 1 });
    box(s, cx(5), cy(1) + 0.86, cw, 0.52, SAND, { color: ORANGE, width: 0.75 });
    tb(s, [{ text: "OAEP hash: ", options: {} }, { text: "{SHA-224, SHA-256}", options: { bold: true, breakLine: true } }, { text: "kept as candidates, never guessed", options: { color: ORANGE_D, fontSize: 10.5 } }], { x: cx(5), y: cy(1) + 0.86, w: cw, h: 0.52, fontSize: 11.5, align: "center", valign: "middle" });
    // arrows
    [0, 1].forEach((r) => [0, 1].forEach((i) => arrowR(s, PX[i] + pw + 0.03, ry[r] + ph / 2, pg - 0.06, ORANGE)));
    const c3 = PX[2] + pw / 2, c1 = PX[0] + pw / 2, midY = ry[0] + ph + 0.11;
    s.addShape(pres.shapes.LINE, { x: c3, y: ry[0] + ph, w: 0, h: 0.11, line: { color: ORANGE, width: 1.25 } });
    s.addShape(pres.shapes.LINE, { x: c1, y: midY, w: c3 - c1, h: 0, line: { color: ORANGE, width: 1.25 } });
    varrow(s, c1, midY, ry[1] - midY, ORANGE);
    const cbY = ry[1] + ph + 0.12;
    varrow(s, PX[2] + pw / 2, ry[1] + ph, 0.12, ORANGE);
    box(s, px0, cbY, 3 * pw + 2 * pg, 0.4, PETROL);
    tb(s, [{ text: "CBOM entry", options: { bold: true } }, { text: "     name: RSA-3072     occurrences: main.main, main.decrypt     hash: SHA-224 | SHA-256" }], { x: px0, y: cbY, w: 3 * pw + 2 * pg, h: 0.4, fontSize: 13, color: "FFFFFF", align: "center", valign: "middle" });
    takeaway(s, "Only functions that call crypto are decompiled: cost follows the crypto code, not the binary size", 6.3);
    s.addNotes("Backup. Lane 5 says how the algorithms are used, followed here for one RSA key.\n" +
      "1: only functions that call crypto APIs are decompiled. 2: Ghidra lifts each function; in a stripped binary the callee is a bare address, which pclntab names. 3: arguments come from Go's registers: the random source is an interface, two registers; bits arrives in CX as 0xC00.\n" +
      "4: each argument becomes a typed value, whatever its shape. 5: a declarative rule says which argument sets which field, in which unit. 6: a key inherits the size of the call that made it; a value that cannot be pinned down, like the OAEP hash, stays a set of candidates.");
  }

  await pres.writeFile({ fileName: OUT });
  await applyTheme(OUT, THEME);
  console.log("wrote", OUT);
}
main().catch((e) => { console.error(e); process.exit(1); });
