<?php
// Records the arguments each watched crypto call really receives, with its caller's line, into
// truth.json: `php truth_hook.php` (PHP 8.3, the official php:8.3-cli image). The fixture lives in
// `namespace App`, where an unqualified call resolves to App\<function> first: each wrapper
// records and calls the global function. Not loaded by the scanner.
namespace App;

$GLOBALS["truth"] = [];
const WATCHED = [
    "openssl_pkey_new", "openssl_encrypt", "openssl_decrypt", "openssl_digest", "hash",
    "hash_hmac", "md5", "sha1", "openssl_pbkdf2", "hash_pbkdf2", "password_hash",
    "sodium_crypto_pwhash", "openssl_public_encrypt", "openssl_private_decrypt", "openssl_sign",
    "sodium_crypto_aead_chacha20poly1305_ietf_encrypt",
];
function plain($v) {
    if (is_string($v) && !preg_match('//u', $v)) return null;  // binary: not a literal
    if (is_scalar($v)) return $v;
    if (is_array($v)) return array_map(__NAMESPACE__ . '\plain', $v);
    return null;
}
function record(string $fn, array $args): void {
    $at = debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 2)[1];
    $GLOBALS["truth"][] = ["api" => $fn, "file" => basename($at["file"]), "line" => $at["line"],
                           "args" => array_map(__NAMESPACE__ . '\plain', $args)];
}
// Functions that write an output through a reference get wrappers with php-src's own
// parameter names (named arguments keep working) and the reference kept.
function openssl_encrypt($data, $cipher_algo, $passphrase, $options = 0, $iv = "", &$tag = null,
                         $aad = "", $tag_length = 16) {
    record("openssl_encrypt", func_get_args());
    return \openssl_encrypt($data, $cipher_algo, $passphrase, $options, $iv, $tag, $aad, $tag_length);
}
function openssl_public_encrypt($data, &$encrypted_data, $public_key, $padding = OPENSSL_PKCS1_PADDING) {
    record("openssl_public_encrypt", func_get_args());
    return \openssl_public_encrypt($data, $encrypted_data, $public_key, $padding);
}
function openssl_private_decrypt($data, &$decrypted_data, $private_key, $padding = OPENSSL_PKCS1_PADDING) {
    record("openssl_private_decrypt", func_get_args());
    return \openssl_private_decrypt($data, $decrypted_data, $private_key, $padding);
}
function openssl_sign($data, &$signature, $private_key, $algorithm = OPENSSL_ALGO_SHA1) {
    record("openssl_sign", func_get_args());
    return \openssl_sign($data, $signature, $private_key, $algorithm);
}
$explicit = ["openssl_encrypt", "openssl_public_encrypt", "openssl_private_decrypt", "openssl_sign"];
foreach (array_diff(WATCHED, $explicit) as $fn) {
    $global = '\\' . $fn;  // the global function, called from the App namespace
    eval("namespace App; function $fn(...\$a) { record('$fn', \$a); return $global(...\$a); }");
}
register_shutdown_function(function () {
    file_put_contents(__DIR__ . "/truth.json", json_encode($GLOBALS["truth"], JSON_PRETTY_PRINT) . "\n");
});
require __DIR__ . "/app/main.php";
