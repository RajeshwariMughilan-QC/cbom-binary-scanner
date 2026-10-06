"""OpenSSH algorithm identifiers -> (vocabulary name, params, weakness id).  Used by adapters whose tools speak SSH names."""
import re


def ssh_to_vocab(n):
    """returns (name, params, weakness_or_None) or None"""
    b = n.split("@")[0].replace("-etm", "")
    m = re.fullmatch(r"aes(\d+)-(ctr|cbc|gcm)", b)
    if m:
        return f"AES-{m.group(1)}-{m.group(2).upper()}", {}, ("ssh-cbc-cipher" if m.group(2) == "cbc" else None)
    if b == "chacha20-poly1305":
        return "ChaCha20-Poly1305", {}, None
    if b == "3des-cbc":
        return "3DES-CBC", {}, "ssh-cbc-cipher"
    if b.startswith("arcfour"):
        return "RC4", {}, "weak-cipher-rc4"
    if b == "blowfish-cbc":
        return "Blowfish-CBC", {}, "ssh-cbc-cipher"
    if b == "cast128-cbc":
        return "CAST5-CBC", {}, "ssh-cbc-cipher"
    m = re.fullmatch(r"hmac-(sha2-(256|512)|sha1|md5)(-96)?", b)
    if m:
        h = {"sha2-256": "SHA-256", "sha2-512": "SHA-512", "sha1": "SHA-1", "md5": "MD5"}[m.group(1)]
        return "HMAC", {"hash": h}, {"SHA-1": "weak-mac-sha1", "MD5": "weak-mac-md5"}.get(h)
    if b.startswith("umac"):
        return "HMAC", {}, None
    if b.startswith("curve25519-sha256"):
        return "X25519", {}, None
    if b.startswith("sntrup761x25519"):
        return "X25519", {}, None
    if b.startswith("mlkem768x25519"):
        return "X25519MLKEM768", {}, None
    m = re.fullmatch(r"ecdh-sha2-nistp(256|384|521)", b)
    if m:
        return "ECDH", {"curve": {"256": "secp256r1", "384": "secp384r1", "521": "secp521r1"}[m.group(1)]}, None
    m = re.fullmatch(r"diffie-hellman-group(1|14|16|18)-(sha1|sha256|sha512)", b)
    if m:
        grp = {"1": "modp1024", "14": "modp2048", "16": "modp4096", "18": "modp8192"}[m.group(1)]
        w = "weak-kex-dh-lt-2048" if m.group(1) == "1" else ("ssh-sha1-kex" if m.group(2) == "sha1" else None)
        return "DH", {"group": grp}, w
    if b.startswith("diffie-hellman-group-exchange"):
        return "DH", {}, ("ssh-sha1-kex" if b.endswith("sha1") else None)
    if b == "ssh-ed25519":
        return "Ed25519", {}, None
    if b in ("rsa-sha2-256", "rsa-sha2-512"):
        return "RSA", {}, None
    if b == "ssh-rsa":
        return "RSA", {}, "ssh-sha1-kex"
    if b == "ssh-dss":
        return "DSA", {}, "ssh-dsa-hostkey"
    m = re.fullmatch(r"ecdsa-sha2-nistp(256|384|521)", b)
    if m:
        return "ECDSA", {"curve": {"256": "secp256r1", "384": "secp384r1", "521": "secp521r1"}[m.group(1)]}, None
    return None
