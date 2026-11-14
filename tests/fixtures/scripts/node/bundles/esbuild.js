"use strict";
var __getOwnPropNames = Object.getOwnPropertyNames;
var __commonJS = (cb, mod) => function __require() {
  return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
};

// store.js
var require_store = __commonJS({
  "store.js"(exports2, module2) {
    var { createCipheriv, randomBytes, scryptSync: scryptSync2 } = require("node:crypto");
    var KEY_LENGTH = 24;
    function seal() {
      const key = scryptSync2("passphrase", "pepperpepperpepp", KEY_LENGTH, { cost: 1 << 14 });
      return createCipheriv("aes-192-cbc", key, randomBytes(16));
    }
    module2.exports = { seal };
  }
});

// main.js
var crypto = require("node:crypto");
var { scryptSync, pbkdf2Sync: deriveKey } = require("crypto");
var tls = require("tls");
var store = require_store();
var RSA_BITS = 1024 * 3;
var CIPHER = "aes-256-gcm";
var ITERATIONS = 6e5;
function keys() {
  crypto.generateKeyPairSync("rsa", { modulusLength: RSA_BITS });
  crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  crypto.generateKeyPairSync("rsa-pss", { modulusLength: 2048, hashAlgorithm: "sha384", saltLength: 32 });
  crypto.generateKeyPairSync("ed25519");
  crypto.generateKeySync("hmac", { length: 512 });
}
function symmetric() {
  const key = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(CIPHER, key, iv, { authTagLength: 12 });
  cipher.update("data");
  crypto.createCipheriv("chacha20-poly1305", key, iv, { authTagLength: 16 });
  crypto.createHash("sha3-256").update("x").digest("hex");
  crypto.createHmac("sha512", key).update("x").digest();
}
function kdf() {
  deriveKey("pw", "saltsaltsaltsalt", ITERATIONS, 32, "sha256");
  scryptSync("pw", "saltsaltsaltsalt", 64, { N: 16384, r: 8, p: 2 });
  crypto.hkdfSync("sha384", "ikm", "salt", "info", 48);
}
function rsa() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
  const sealed = crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    Buffer.from("secret")
  );
  crypto.privateDecrypt(
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    sealed
  );
  crypto.createSign("RSA-SHA256").update("m").sign(privateKey);
  crypto.createECDH("secp384r1").generateKeys();
}
async function web() {
  const subtle = crypto.webcrypto.subtle;
  await subtle.generateKey({ name: "AES-GCM", length: 128 }, true, ["encrypt"]);
  await subtle.generateKey(
    { name: "RSA-PSS", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-384" },
    true,
    ["sign", "verify"]
  );
  await subtle.generateKey({ name: "ECDSA", namedCurve: "P-521" }, true, ["sign"]);
  await subtle.digest("SHA-512", Buffer.from("x"));
}
function context() {
  tls.createSecureContext({ minVersion: "TLSv1.3", ciphers: "TLS_AES_256_GCM_SHA384" });
}
module.exports = { run: async () => {
  keys();
  symmetric();
  kdf();
  rsa();
  await web();
  context();
  store.seal();
} };
if (require.main === module) module.exports.run();
