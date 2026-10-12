"""Adapter contract: honest availability, normalisation into the vocabulary, no fabricated output on failure."""
import json
from pathlib import Path

import pytest

from adapters import all_adapters
from adapters.base import RawResult
from adapters.capa import CapaAdapter
from adapters.cbom_scan import CbomScanAdapter
from adapters.mobsf import MobsfAdapter
from adapters.signsrch import SignsrchAdapter, candidates
from adapters.sshnames import ssh_to_vocab
from adapters.testssl_sslyze import iana_suite
from adapters.yara_findcrypt import YaraFindcryptAdapter, clean

FIX = Path(__file__).parent / "fixtures"


def raw(stdout, **kw):
    return RawResult(input_path="x", stdout=stdout, **kw)


def test_every_adapter_declares_contract():
    for a in all_adapters():
        assert a.name and a.categories and a.env in ("windows", "wsl")
        assert callable(a.available) and callable(a.normalise) and callable(a.command)


def test_unavailable_adapter_says_why_and_never_raises(monkeypatch):
    monkeypatch.delenv("MOBSF_URL", raising=False)
    ok, why = MobsfAdapter().available()
    assert ok is False and "MobSF" in why


@pytest.mark.parametrize("cls", [CbomScanAdapter, CapaAdapter, YaraFindcryptAdapter, SignsrchAdapter])
def test_failed_run_yields_no_findings(cls, vocab):
    out = cls().normalise(raw("", error="boom"), vocab)
    assert out.findings == [] and out.libraries == [] and out.weaknesses == []
    out = cls().normalise(raw("", timeout=True), vocab)
    assert out.findings == []


def test_cbom_scan_fixture_certificate(vocab):
    d = json.loads((FIX / "cbom_cert.raw.json").read_text())
    r = RawResult(**{k: v for k, v in d.items() if k in RawResult.__dataclass_fields__})
    out = CbomScanAdapter().normalise(r, vocab)
    names = {f.name for f in out.findings}
    assert "md5WithRSAEncryption" in names and "RSA" in names
    rsa = next(f for f in out.findings if f.name == "RSA")
    assert rsa.params == {"key_bits": 1024}
    canon = [c for f in out.findings for c in vocab.resolve(f.name, f.params)]
    assert any(c.algorithm == "MD5" for c in canon) and any(c.algorithm == "RSA" and c.pdict.get("key_bits") == 1024 for c in canon)


def test_yara_rule_names_map_through_vocabulary(vocab):
    a = YaraFindcryptAdapter()
    out = a.normalise(raw(json.dumps(["SHA256_Constants", "Chacha_128_bit_sigma_constant", "CRC32_poly_Constant", "BASE64_table"])), vocab)
    resolved = [(f.name, [c.algorithm for c in vocab.resolve(f.name)]) for f in out.findings]
    assert any(al and al[0] == "SHA-256" for _, al in resolved)
    assert any(al and al[0] == "CRC32" for _, al in resolved)         # a decoy-class finding stays visible so the scorer can penalise it
    assert any(not al for _, al in resolved)                          # BASE64 is outside the vocabulary: reported as unmapped, not dropped


def test_yara_clean_candidates():
    assert "SHA256" in clean("SHA256_Constants") or "SHA256_Constants" in clean("SHA256_Constants")
    assert clean("RijnDael_AES_CHAR")[0] == "RijnDael_AES_CHAR"


def test_capa_namespace_mapping(vocab):
    doc = {"rules": {"encrypt data using AES": {"meta": {"namespace": "data-manipulation/encryption/aes"}},
                     "hash data using SHA256": {"meta": {"namespace": "data-manipulation/hashing/sha256"}},
                     "get common file path": {"meta": {"namespace": "host-interaction/file-system"}}}}
    out = CapaAdapter().normalise(raw(json.dumps(doc)), vocab)
    assert {f.name for f in out.findings} == {"aes", "sha256"}


def test_signsrch_description_candidates():
    assert "AES-Rijndael" in candidates("AES Rijndael S-box [table 256 bytes]") or candidates("AES Rijndael S-box")[0].startswith("AES")


def test_ssh_and_tls_name_tables():
    assert ssh_to_vocab("chacha20-poly1305@openssh.com")[0] == "ChaCha20-Poly1305"
    assert ssh_to_vocab("hmac-sha1")[2] == "weak-mac-sha1"
    assert ssh_to_vocab("diffie-hellman-group1-sha1")[1] == {"group": "modp1024"}
    assert ssh_to_vocab("not-an-algorithm") is None
    algs = [a for a, _ in iana_suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")]
    assert algs == ["ECDH", "RSA", "AES-128-GCM", "SHA-256"]
    assert ("RC4", {}) in iana_suite("TLS_RSA_WITH_RC4_128_SHA")


def test_usage_is_never_invented(vocab):
    out = YaraFindcryptAdapter().normalise(raw(json.dumps(["SHA256_Constants"])), vocab)
    assert all(f.usage is None for f in out.findings)


# ---- fixes after the first full run (2026-10-12) ----
def test_cbom_scan_weaknesses_are_translated_from_the_scanners_own_flags():
    from adapters.cbom_scan import weakness_ids
    assert weakness_ids("protocol:TLSv1.0 (RFC 8996); cipher:DES-CBC3-SHA (Sweet32); cipher:RC4-MD5 (RFC 7465)") ==         ["tls-1.0-enabled", "weak-cipher-3des", "weak-cipher-rc4"]
    assert weakness_ids("ssh-kex:diffie-hellman-group1-sha1 (x); ssh-key:ssh-dss (y); ssh-private-key:unencrypted (z)") ==         ["weak-kex-dh-lt-2048", "ssh-dsa-hostkey", "private-key-unencrypted"]
    assert weakness_ids("using broken MD5 hash algorithm [ssh-audit FAIL_MD5])") == []      # reason fragments are not flags
    assert weakness_ids("") == []


def test_cbom_scan_normalise_reads_protocol_weaknesses():
    doc = {"components": [{"name": "TLS", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.0"}},
                           "properties": [{"name": "cbom:protocol_weaknesses", "value": "protocol:TLSv1.0 (RFC 8996)"}]}]}
    out = CbomScanAdapter().normalise(raw(json.dumps(doc)), None)
    assert out.weaknesses == ["tls-1.0-enabled"]


@pytest.mark.parametrize("desc,expected", [("RawDES sbox1 [32.le.256]", "DES"), ("RIJNDAEL1_DS [..33]", "AES"), ("TWOFISH1_DS [..40]", "Twofish"),
                                           ("WHIRILPOOL_DS [64.le.64]", "Whirlpool"), ("SMS4 sbox [..256]", "SM4")])
def test_signsrch_db_label_conventions_resolve(desc, expected):
    from scorer.vocabulary import Vocabulary
    v = Vocabulary()
    hit = next(c for c in candidates(desc) if v.resolve(c))
    assert v.resolve(hit)[0].family == expected


def test_signsrch_generic_labels_stay_unmapped():
    from scorer.vocabulary import Vocabulary
    v = Vocabulary()
    assert not any(v.resolve(c) for c in candidates("padding used in hashing algorithms (0x80 0 ... 0) [..64]"))


def test_yara_vendor_prefixed_rule_resolves():
    from scorer.vocabulary import Vocabulary
    v = Vocabulary()
    assert next(c for c in clean("OpenSSL_DSA") if v.resolve(c)) == "DSA"


def test_library_tools_are_not_scored_on_algorithms():
    from adapters.syft import SyftAdapter
    assert SyftAdapter.reports_algorithms is False and CbomScanAdapter.reports_algorithms is True
