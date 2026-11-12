// Bundle fixture for `deno compile` (dossier 0034): the scanner must report the same call
// sites from a compiled executable as from these files (tests/_internal/scripts/test_deno_bundles.py).
import crypto from "node:crypto";
import { scryptSync } from "node:crypto";
import { seal } from "./store.ts";

const RSA_BITS: number = 1024 * 3;
const CIPHER = "aes-" + 256 + "-gcm";

export function keys(): void {
  crypto.generateKeyPairSync("rsa", { modulusLength: RSA_BITS });
  crypto.generateKeyPairSync("ec", { namedCurve: "prime256v1" });
}

export function symmetric(): void {
  const key = crypto.randomBytes(32);
  crypto.createCipheriv(CIPHER, key, crypto.randomBytes(12));
  crypto.createCipheriv("chacha20-poly1305", key, crypto.randomBytes(12), { authTagLength: 16 });
  crypto.createHash("sha3-256").update("x").digest("hex");
  scryptSync("pw", "saltsaltsaltsalt", 64, { N: 16384, r: 8, p: 2 });
}

export async function web(): Promise<void> {
  await crypto.webcrypto.subtle.digest("SHA-512", new Uint8Array(1));
}

keys();
symmetric();
seal();
await web();
