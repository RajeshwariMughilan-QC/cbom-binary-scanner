// Bundle fixture for `deno compile` (dossier 0034), WebCrypto only so that no npm types are
// bundled: tests/_internal/scripts/test_deno_bundles.py reads it back from each release's layout.
import { wrapKey } from "./keys.ts";

const HASH = "SHA-" + 384;

export async function main(): Promise<void> {
  await crypto.subtle.digest(HASH, new Uint8Array(1));
  await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-521" }, true, ["sign"]);
  await wrapKey();
}

await main();
