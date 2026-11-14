// Execution-truth fixture for the JavaScript library rules (dossier 0034, milestone 5): every
// call runs under ../truth_hook.js, which records the arguments each library really receives
// (../truth.json). The scanner must report those values and no others
// (tests/_internal/scripts/test_js_library_truth.py).
"use strict";
const jwt = require("jsonwebtoken");
const { generateKeyPair, generateSecret, SignJWT, CompactSign } = require("jose");
const CryptoJS = require("crypto-js");
const PBKDF2 = require("crypto-js/pbkdf2");
const forge = require("node-forge");
const bcrypt = require("bcrypt");
const bcryptjs = require("bcryptjs");
const argon2 = require("argon2");

const SECRET = "secret-secret-secret-secret-secret";
const ROUNDS = 6 + 6;

async function tokens() {
  const token = jwt.sign({ sub: "u" }, SECRET, { algorithm: "HS384", noTimestamp: true });
  jwt.verify(token, SECRET, { algorithms: ["HS384"] });
  const { privateKey } = await generateKeyPair("PS256", { modulusLength: 3072 });
  await generateKeyPair("ES384");
  await generateKeyPair("EdDSA", { crv: "Ed25519" });
  await generateSecret("HS512");
  await new SignJWT({ sub: "u" }).setProtectedHeader({ alg: "PS256" }).sign(privateKey);
  const key = new TextEncoder().encode(SECRET);
  await new CompactSign(new TextEncoder().encode("x")).setProtectedHeader({ alg: "HS256" }).sign(key);
}

function cryptojs() {
  CryptoJS.AES.encrypt("message", "passphrase");
  CryptoJS.TripleDES.encrypt("message", "passphrase");
  CryptoJS.SHA256("message");
  CryptoJS.SHA512("message");
  CryptoJS.MD5("message");
  CryptoJS.HmacSHA256("message", "key");
  CryptoJS.PBKDF2("password", "salt", { keySize: 256 / 32, iterations: 10000, hasher: CryptoJS.algo.SHA256 });
  PBKDF2("password", "salt", { keySize: 4, iterations: 2000, hasher: CryptoJS.algo.SHA512 });
}

function forgeCalls() {
  forge.pki.rsa.generateKeyPair({ bits: 1024, e: 0x10001 });
  forge.pki.rsa.generateKeyPair(1024);
  forge.pki.ed25519.generateKeyPair();
  forge.pkcs5.pbkdf2("password", "saltsaltsaltsalt", 1000, 32, forge.md.sha256.create());
  forge.cipher.createCipher("AES-GCM", "0123456789abcdef0123456789abcdef");
  forge.md.sha384.create();
}

async function passwords() {
  bcrypt.hashSync("pw", ROUNDS);
  await bcrypt.genSalt(10);
  bcryptjs.hashSync("pw", 8);
  bcryptjs.genSaltSync(9);
  await argon2.hash("pw", { type: argon2.argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1, hashLength: 32 });
  await argon2.hash("pw", { type: argon2.argon2i });
}

(async () => {
  await tokens();
  cryptojs();
  forgeCalls();
  await passwords();
})();
