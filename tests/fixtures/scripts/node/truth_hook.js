// Records the arguments each watched crypto call really receives, with its caller's line, into
// truth.json: `node -r ./truth_hook.js app/main.js` (Node 20+). Not loaded by the scanner.
"use strict";
const crypto = require("crypto");
const tls = require("tls");
const fs = require("fs");
const path = require("path");
const out = [];

function where() {
  const line = new Error().stack.split("\n").find((l) => l.includes(`${path.sep}app${path.sep}`));
  const m = line && line.match(/([\w.]+):(\d+):\d+\)?$/);
  return m ? { file: m[1], line: Number(m[2]) } : null;
}
function plain(value) {
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return value;
  if (value && typeof value === "object" && !Buffer.isBuffer(value) && !ArrayBuffer.isView(value) && !(value instanceof crypto.KeyObject)) {
    const o = {};
    for (const [k, v] of Object.entries(value)) { const p = plain(v); if (p !== undefined) o[k] = p; }
    return o;
  }
  return undefined;
}
function wrap(owner, name, label) {
  const original = owner[name];
  owner[name] = function (...args) {
    const at = where();
    if (at) out.push({ api: label, ...at, args: args.map(plain) });
    return original.apply(this, args);
  };
}
for (const fn of ["generateKeyPairSync", "generateKeySync", "createCipheriv", "createHash", "createHmac",
  "pbkdf2Sync", "scryptSync", "hkdfSync", "publicEncrypt", "privateDecrypt", "createSign", "createECDH"]) {
  wrap(crypto, fn, `crypto.${fn}`);
}
const subtle = crypto.webcrypto.subtle;
for (const fn of ["generateKey", "digest"]) wrap(subtle, fn, `crypto.webcrypto.subtle.${fn}`);
wrap(tls, "createSecureContext", "tls.createSecureContext");
process.on("exit", () => {
  fs.writeFileSync(path.join(__dirname, "truth.json"), JSON.stringify(out, null, 1) + "\n");
});
