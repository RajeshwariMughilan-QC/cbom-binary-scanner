/******/ (() => { // webpackBootstrap
/******/ 	var __webpack_modules__ = ({

/***/ "./main.js":
/*!*****************!*\
  !*** ./main.js ***!
  \*****************/
/***/ ((module, __unused_webpack_exports, __webpack_require__) => {

"use strict";
/* module decorator */ module = __webpack_require__.nmd(module);
// Execution-truth fixture for the JavaScript rules (dossier 0034): every crypto call here runs
// under truth_hook.js, which records the arguments Node really receives (truth.json). The scanner
// must report those values and no others (tests/_internal/scripts/test_js_truth.py).

const crypto = __webpack_require__(/*! node:crypto */ "node:crypto");
const { scryptSync, pbkdf2Sync: deriveKey } = __webpack_require__(/*! crypto */ "crypto");
const tls = __webpack_require__(/*! tls */ "tls");
const store = __webpack_require__(/*! ./store */ "./store.js");

const RSA_BITS = 1024 * 3;
const CIPHER = "aes-" + 256 + "-gcm";
const ITERATIONS = 600000;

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
    Buffer.from("secret"),
  );
  crypto.privateDecrypt(
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: "sha256" },
    sealed,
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
    ["sign", "verify"],
  );
  await subtle.generateKey({ name: "ECDSA", namedCurve: "P-521" }, true, ["sign"]);
  await subtle.digest("SHA-512", Buffer.from("x"));
}

function context() {
  tls.createSecureContext({ minVersion: "TLSv1.3", ciphers: "TLS_AES_256_GCM_SHA384" });
}

module.exports = { run: async () => { keys(); symmetric(); kdf(); rsa(); await web(); context(); store.seal(); } };
if (__webpack_require__.c[__webpack_require__.s] === module) module.exports.run();


/***/ }),

/***/ "./store.js":
/*!******************!*\
  !*** ./store.js ***!
  \******************/
/***/ ((module, __unused_webpack_exports, __webpack_require__) => {

// A second module of the fixture: ES-module-style names through a destructured require.
const { createCipheriv, randomBytes, scryptSync } = __webpack_require__(/*! node:crypto */ "node:crypto");

const KEY_LENGTH = 24;

function seal() {
  const key = scryptSync("passphrase", "pepperpepperpepp", KEY_LENGTH, { cost: 1 << 14 });
  return createCipheriv("aes-192-cbc", key, randomBytes(16));
}

module.exports = { seal };


/***/ }),

/***/ "crypto":
/*!*************************!*\
  !*** external "crypto" ***!
  \*************************/
/***/ ((module) => {

"use strict";
module.exports = require("crypto");

/***/ }),

/***/ "node:crypto":
/*!******************************!*\
  !*** external "node:crypto" ***!
  \******************************/
/***/ ((module) => {

"use strict";
module.exports = require("node:crypto");

/***/ }),

/***/ "tls":
/*!**********************!*\
  !*** external "tls" ***!
  \**********************/
/***/ ((module) => {

"use strict";
module.exports = require("tls");

/***/ })

/******/ 	});
/************************************************************************/
/******/ 	// The module cache
/******/ 	var __webpack_module_cache__ = {};
/******/ 	
/******/ 	// The require function
/******/ 	function __webpack_require__(moduleId) {
/******/ 		// Check if module is in cache
/******/ 		var cachedModule = __webpack_module_cache__[moduleId];
/******/ 		if (cachedModule !== undefined) {
/******/ 			return cachedModule.exports;
/******/ 		}
/******/ 		// Create a new module (and put it into the cache)
/******/ 		var module = __webpack_module_cache__[moduleId] = {
/******/ 			id: moduleId,
/******/ 			loaded: false,
/******/ 			exports: {}
/******/ 		};
/******/ 	
/******/ 		// Execute the module function
/******/ 		__webpack_modules__[moduleId](module, module.exports, __webpack_require__);
/******/ 	
/******/ 		// Flag the module as loaded
/******/ 		module.loaded = true;
/******/ 	
/******/ 		// Return the exports of the module
/******/ 		return module.exports;
/******/ 	}
/******/ 	
/******/ 	// expose the module cache
/******/ 	__webpack_require__.c = __webpack_module_cache__;
/******/ 	
/************************************************************************/
/******/ 	/* webpack/runtime/node module decorator */
/******/ 	(() => {
/******/ 		__webpack_require__.nmd = (module) => {
/******/ 			module.paths = [];
/******/ 			if (!module.children) module.children = [];
/******/ 			return module;
/******/ 		};
/******/ 	})();
/******/ 	
/************************************************************************/
/******/ 	
/******/ 	// module cache are used so entry inlining is disabled
/******/ 	// startup
/******/ 	// Load entry module and return exports
/******/ 	var __webpack_exports__ = __webpack_require__(__webpack_require__.s = "./main.js");
/******/ 	
/******/ })()
;