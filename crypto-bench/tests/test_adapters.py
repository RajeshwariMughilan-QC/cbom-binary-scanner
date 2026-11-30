"""Adapter contract for the two scanners: honest availability, normalisation into the vocabulary, no fabricated output on failure."""
import json
from pathlib import Path

import pytest

from adapters import all_adapters
from adapters.base import RawResult
from adapters.bin_analyzer import BinAnalyzerAdapter, weakness_ids
from adapters.qdrishti_binary import QdrishtiBinaryAdapter
from adapters.sshnames import ssh_to_vocab

FIX = Path(__file__).parent / "fixtures"


def raw(stdout, **kw):
    return RawResult(input_path="x", stdout=stdout, **kw)


def service_answer(native_cbom, qd_cbom=None):
    """what the bin-analyzer container answers to POST /scan"""
    return json.dumps({"cbom": qd_cbom or {"components": []}, "native_cbom": native_cbom, "summary": {}, "files_scanned": 1, "errors": [], "ghidra": False})


def test_exactly_the_two_scanners():
    assert sorted(a.name for a in all_adapters()) == ["bin-analyzer", "qdrishti-binary"]


def test_every_adapter_declares_contract():
    for a in all_adapters():
        assert a.name and a.categories and a.env in ("windows", "wsl")
        assert callable(a.available) and callable(a.normalise) and callable(a.command)


def test_bin_analyzer_down_says_why_and_never_raises(monkeypatch):
    monkeypatch.setenv("BIN_ANALYZER_URL", "http://127.0.0.1:9")      # nothing listens on the discard port
    monkeypatch.setenv("BIN_ANALYZER_AUTOSTART", "0")
    ok, why = BinAnalyzerAdapter().available()
    assert ok is False and "does not answer" in why


@pytest.mark.parametrize("cls", [BinAnalyzerAdapter, QdrishtiBinaryAdapter])
def test_failed_run_yields_no_findings(cls, vocab):
    out = cls().normalise(raw("", error="boom"), vocab)
    assert out.findings == [] and out.libraries == [] and out.weaknesses == []
    out = cls().normalise(raw("", timeout=True), vocab)
    assert out.findings == []


def test_bin_analyzer_scores_the_detailed_cbom(vocab):
    d = json.loads((FIX / "cbom_cert.raw.json").read_text())
    out = BinAnalyzerAdapter().normalise(raw(service_answer(json.loads(d["stdout"]))), vocab)
    names = {f.name for f in out.findings}
    assert "md5WithRSAEncryption" in names and "RSA" in names
    rsa = next(f for f in out.findings if f.name == "RSA")
    assert rsa.params == {"key_bits": 1024}
    canon = [c for f in out.findings for c in vocab.resolve(f.name, f.params)]
    assert any(c.algorithm == "MD5" for c in canon) and any(c.algorithm == "RSA" and c.pdict.get("key_bits") == 1024 for c in canon)


def test_qdrishti_reads_its_own_cbom(vocab):
    doc = {"components": [{"type": "cryptographic-asset", "name": "ARIA", "bom-ref": "c1",
                           "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "block-cipher"}}},
                          {"type": "library", "name": "OpenSSL", "version": "3.5.0"}]}
    out = QdrishtiBinaryAdapter().normalise(raw(json.dumps(doc)), vocab)
    assert [f.name for f in out.findings] == ["ARIA"] and out.libraries == [("OpenSSL", "3.5.0")]


def test_ssh_name_table():
    assert ssh_to_vocab("chacha20-poly1305@openssh.com")[0] == "ChaCha20-Poly1305"
    assert ssh_to_vocab("hmac-sha1")[2] == "weak-mac-sha1"
    assert ssh_to_vocab("diffie-hellman-group1-sha1")[1] == {"group": "modp1024"}
    assert ssh_to_vocab("not-an-algorithm") is None


def test_bin_analyzer_weaknesses_are_translated_from_the_scanners_own_flags():
    assert weakness_ids("protocol:TLSv1.0 (RFC 8996); cipher:DES-CBC3-SHA (Sweet32); cipher:RC4-MD5 (RFC 7465)") == \
        ["tls-1.0-enabled", "weak-cipher-3des", "weak-cipher-rc4"]
    assert weakness_ids("ssh-kex:diffie-hellman-group1-sha1 (x); ssh-key:ssh-dss (y); ssh-private-key:unencrypted (z)") == \
        ["weak-kex-dh-lt-2048", "ssh-dsa-hostkey", "private-key-unencrypted"]
    assert weakness_ids("using broken MD5 hash algorithm [ssh-audit FAIL_MD5])") == []      # reason fragments are not flags
    assert weakness_ids("") == []


def test_bin_analyzer_normalise_reads_protocol_weaknesses():
    doc = {"components": [{"name": "TLS", "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.0"}},
                           "properties": [{"name": "cbom:protocol_weaknesses", "value": "protocol:TLSv1.0 (RFC 8996)"}]}]}
    out = BinAnalyzerAdapter().normalise(raw(service_answer(doc)), None)
    assert out.weaknesses == ["tls-1.0-enabled"]


def test_runtime_provided_algorithms_are_not_the_programs(vocab):
    doc = {"components": [{"name": "AES", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {}},
                           "properties": [{"name": "cbom:usage", "value": "runtime-provided"}]}]}
    assert BinAnalyzerAdapter().normalise(raw(service_answer(doc)), vocab).findings == []
