<?php
// Execution-truth fixture for the PHP library rules (dossier 0034, milestone 5): run under an
// Xdebug function trace (../trace.sh), which records every call's real arguments and line
// (../truth.json). The scanner must report those values and no others
// (tests/_internal/scripts/test_php_library_truth.py).
require __DIR__ . '/vendor/autoload.php';

use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\AES;
use phpseclib3\Crypt\TripleDES;
use phpseclib3\Crypt\Hash;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

const BITS = 1024 + 1024;

function keys() {
    $private = RSA::createKey(BITS);
    $private->withPadding(RSA::ENCRYPTION_OAEP)->withHash('sha256');
    $private->getPublicKey()->withMGFHash('sha384');
    RSA::createKey();
    EC::createKey('secp384r1');
    EC::createKey('Ed25519');
    return $private;
}

function ciphers() {
    $aes = new AES('gcm');
    $aes->setKeyLength(256);
    $aes->setPassword('password', 'pbkdf2', 'sha512', 'saltsalt', 5000, 32);
    new TripleDES('cbc');
    new Hash('sha384');
    new Hash();
}

function tokens() {
    $key = str_repeat('k', 64);
    $jwt = JWT::encode(['sub' => 'u'], $key, 'HS512');
    JWT::decode($jwt, new Key($key, 'HS512'));
}

keys();
ciphers();
tokens();
