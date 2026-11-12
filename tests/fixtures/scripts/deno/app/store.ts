import { createCipheriv, pbkdf2Sync, randomBytes } from "node:crypto";

const ITERATIONS = 600000;

export function seal(): void {
  const key = pbkdf2Sync("pw", "saltsaltsaltsalt", ITERATIONS, 24, "sha256");
  createCipheriv("aes-192-cbc", key, randomBytes(16));
}
