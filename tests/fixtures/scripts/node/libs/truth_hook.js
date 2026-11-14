// Records the arguments each watched library call really receives, with its caller's line, into
// truth.json: `node -r ./truth_hook.js app/main.js` (Node 22, the libraries pinned in
// app/package.json). A call counts only when the fixture itself made it (its direct caller's
// frame is in app/), not when a library calls itself. Library objects passed as arguments are
// recorded by name: `CryptoJS.algo.SHA256` as {"name": "crypto-js.algo.SHA256"}, what
// `forge.md.sha256.create()` returned as {"call": "node-forge.md.sha256.create"}.
// Not loaded by the scanner.
"use strict";
const Module = require("module");
const fs = require("fs");
const path = require("path");
const out = [];
const named = new Map(); // object -> {"name"} / {"call"}
const APP = `${path.sep}app${path.sep}`;

function where() {
  const frames = new Error().stack.split("\n").slice(3); // wrapper, where(), then the caller
  const m = frames[0] && frames[0].includes(APP) && !frames[0].includes("node_modules") && frames[0].match(/([\w.]+):(\d+):\d+\)?$/);
  return m ? { file: m[1], line: Number(m[2]) } : null;
}
function plain(value) {
  if (named.has(value)) return named.get(value);
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) return value.map(plain);
  if (value && typeof value === "object" && Object.getPrototypeOf(value) === Object.prototype) {
    const o = {};
    for (const [k, v] of Object.entries(value)) { const p = plain(v); if (p !== undefined) o[k] = p; }
    return o;
  }
  return undefined;
}
function wrap(owner, name, label) {
  const original = owner[name];
  if (typeof original !== "function") throw new Error(`${label} is not a function`);
  const wrapped = function (...args) {
    const at = where();
    if (at) out.push({ api: label, ...at, args: args.map(plain) });
    const result = new.target ? Reflect.construct(original, args, new.target) : original.apply(this, args);
    if (result && typeof result === "object" && label.startsWith("node-forge.md.")) {
      named.set(result, { call: label });
    }
    return result;
  };
  Object.defineProperty(owner, name, { value: wrapped, writable: true, configurable: true });
}
const WATCH = {
  jsonwebtoken: (m) => ["sign", "verify"].forEach((f) => wrap(m, f, `jsonwebtoken.${f}`)),
  jose: (m) => {
    ["generateKeyPair", "generateSecret"].forEach((f) => wrap(m, f, `jose.${f}`));
    for (const c of ["SignJWT", "CompactSign"]) wrap(m[c].prototype, "setProtectedHeader", `jose.${c}.setProtectedHeader`);
  },
  "crypto-js": (m) => {
    ["AES", "TripleDES"].forEach((c) => wrap(m[c], "encrypt", `crypto-js.${c}.encrypt`));
    ["SHA256", "SHA512", "MD5", "HmacSHA256", "PBKDF2"].forEach((f) => wrap(m, f, `crypto-js.${f}`));
    for (const [k, v] of Object.entries(m.algo)) named.set(v, { name: `crypto-js.algo.${k}` });
  },
  "node-forge": (m) => {
    wrap(m.pki.rsa, "generateKeyPair", "node-forge.pki.rsa.generateKeyPair");
    wrap(m.pki.ed25519, "generateKeyPair", "node-forge.pki.ed25519.generateKeyPair");
    wrap(m.pkcs5, "pbkdf2", "node-forge.pkcs5.pbkdf2");
    wrap(m.cipher, "createCipher", "node-forge.cipher.createCipher");
    ["sha256", "sha384"].forEach((d) => wrap(m.md[d], "create", `node-forge.md.${d}.create`));
  },
  bcrypt: (m) => ["hashSync", "genSalt"].forEach((f) => wrap(m, f, `bcrypt.${f}`)),
  bcryptjs: (m) => ["hashSync", "genSaltSync"].forEach((f) => wrap(m, f, `bcryptjs.${f}`)),
  argon2: (m) => wrap(m, "hash", "argon2.hash"),
};
const done = new Set();
const load = Module._load;
Module._load = function (request, parent, isMain) {
  let exported = load.apply(this, arguments);
  if (WATCH[request] && !done.has(request)) {
    done.add(request);
    WATCH[request](exported);
  } else if (request === "crypto-js/pbkdf2" && !done.has(request)) {
    done.add(request);
    const fn = exported;
    const holder = { pbkdf2: fn };
    wrap(holder, "pbkdf2", "crypto-js/pbkdf2");
    exported = holder.pbkdf2;
  }
  return exported;
};
process.on("exit", () => {
  fs.writeFileSync(path.join(__dirname, "truth.json"), JSON.stringify(out, null, 1) + "\n");
});
