// A second module of the fixture: ES-module-style names through a destructured require.
const { createCipheriv, randomBytes, scryptSync } = require("node:crypto");

const KEY_LENGTH = 24;

function seal() {
  const key = scryptSync("passphrase", "pepperpepperpepp", KEY_LENGTH, { cost: 1 << 14 });
  return createCipheriv("aes-192-cbc", key, randomBytes(16));
}

module.exports = { seal };
