<?php
// Execution-truth fixture for the PHP rules (dossier 0034): every crypto call here runs under
// truth_hook.php, which records the arguments PHP really receives (truth.json). The scanner must
// report those values and no others (tests/_internal/scripts/test_php_truth.py).
namespace App;

const CIPHER = "aes-" . 256 . "-gcm";
define('RSA_BITS', 1024 * 3);

function keys(): void
{
    openssl_pkey_new(["private_key_bits" => RSA_BITS, "private_key_type" => OPENSSL_KEYTYPE_RSA]);
    openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_EC, "curve_name" => "prime256v1"]);
}

function symmetric(): void
{
    $key = random_bytes(32);
    $iv = random_bytes(12);
    $sealed = openssl_encrypt("data", CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag, "", 12);
    openssl_decrypt($sealed, CIPHER, $key, OPENSSL_RAW_DATA, $iv, $tag);
    openssl_encrypt(data: "data", cipher_algo: "aes-128-cbc", passphrase: $key, iv: random_bytes(16));
    openssl_digest("data", "sha512");
    hash("sha3-256", "data");
    hash_hmac("sha384", "data", $key);
    md5("data");
    sha1("data");
}

function kdf(): void
{
    openssl_pbkdf2("pw", "saltsaltsaltsalt", 32, 600000);
    openssl_pbkdf2("pw", "saltsaltsaltsalt", 64, 210000, "sha512");
    hash_pbkdf2("sha256", "pw", "saltsaltsaltsalt", 100000);
    password_hash("pw", PASSWORD_ARGON2ID, ["memory_cost" => 1 << 16, "time_cost" => 4, "threads" => 1]);
    password_hash("pw", PASSWORD_BCRYPT, ["cost" => 12]);
    password_hash("pw", PASSWORD_DEFAULT);
    sodium_crypto_pwhash(32, "pw", random_bytes(16), 4, 1 << 26, SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13);
}

function rsa(): void
{
    $private = openssl_pkey_new(["private_key_bits" => 2048, "private_key_type" => OPENSSL_KEYTYPE_RSA]);
    $public = openssl_pkey_get_details($private)["key"];
    openssl_public_encrypt("secret", $sealed, $public, OPENSSL_PKCS1_OAEP_PADDING);
    openssl_private_decrypt($sealed, $plain, $private, OPENSSL_PKCS1_OAEP_PADDING);
    openssl_public_encrypt("secret", $legacy, $public);
    openssl_sign("m", $signature, $private, OPENSSL_ALGO_SHA384);
    openssl_sign("m", $legacySignature, $private);
}

function nacl(): void
{
    $key = sodium_crypto_aead_chacha20poly1305_ietf_keygen();
    sodium_crypto_aead_chacha20poly1305_ietf_encrypt("m", "ad", random_bytes(12), $key);
}

keys();
symmetric();
kdf();
rsa();
nacl();
