"""Tests for tool adapters normalization and error resilience (§9)."""

import json
from pathlib import Path
import pytest
from adapters.base import RawResult
from adapters.cbom_scan import CbomScanAdapter
from adapters.capa import CapaAdapter
from adapters.yara_findcrypt import YaraFindcryptAdapter
from adapters.signsrch import SignsrchAdapter
from scorer.vocabulary import Vocabulary


def test_cbom_scan_normalisation(vocab: Vocabulary):
    adapter = CbomScanAdapter()
    cyclonedx_payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "AES",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "name": "AES-256-GCM",
                        "keyLength": 256,
                        "mode": "GCM",
                    },
                    "usage": "called",
                },
            }
        ],
    }

    raw = RawResult(
        input_path="/path/test",
        exit_code=0,
        stdout=json.dumps(cyclonedx_payload),
        stderr="",
        duration_s=0.1,
    )
    findings = adapter.normalise(raw, vocab)
    assert len(findings) == 1
    assert findings[0].algorithm == "AES-256-GCM"
    assert findings[0].family == "AES"
    assert findings[0].params.get("key_bits") == 256
    assert findings[0].params.get("mode") == "GCM"
    assert findings[0].usage == "called"


def test_capa_normalisation(vocab: Vocabulary):
    adapter = CapaAdapter()
    capa_payload = {
        "rules": {
            "encrypt data using AES via WinCrypt": {
                "meta": {
                    "name": "encrypt data using AES via WinCrypt",
                    "scope": "function",
                }
            }
        }
    }

    raw = RawResult(
        input_path="/path/test.exe",
        exit_code=0,
        stdout=json.dumps(capa_payload),
        stderr="",
        duration_s=0.2,
    )
    findings = adapter.normalise(raw, vocab)
    assert len(findings) == 1
    assert findings[0].family == "AES"
    assert findings[0].confidence == "likely"


def test_yara_findcrypt_normalisation(vocab: Vocabulary):
    adapter = YaraFindcryptAdapter()
    raw_stdout = """AES_Constants [crypto,constants] /path/to/binary
SHA256_K [hash] /path/to/binary
"""
    raw = RawResult(
        input_path="/path/to/binary",
        exit_code=0,
        stdout=raw_stdout,
        stderr="",
        duration_s=0.05,
    )
    findings = adapter.normalise(raw, vocab)
    assert len(findings) == 2
    algs = [f.algorithm for f in findings]
    assert "AES" in algs
    assert "SHA-256" in algs


def test_signsrch_normalisation(vocab: Vocabulary):
    adapter = SignsrchAdapter()
    assert adapter.available() is True
    raw_stdout = """0001a400 AES Rijndael sbox [256]
0002b800 MD5 transform constants [64]
"""
    raw = RawResult(
        input_path="/path/to/binary",
        exit_code=0,
        stdout=raw_stdout,
        stderr="",
        duration_s=0.05,
    )
    findings = adapter.normalise(raw, vocab)
    assert len(findings) == 2
    algs = [f.algorithm for f in findings]
    assert "AES" in algs
    assert "MD5" in algs


def test_adapter_error_resilience(vocab: Vocabulary):
    adapter = CbomScanAdapter()
    raw_error = RawResult(
        input_path="/path/broken",
        exit_code=1,
        stdout="Fatal error: corrupt input binary",
        stderr="Segmentation fault",
        duration_s=0.01,
        error="Crashed",
    )
    findings = adapter.normalise(raw_error, vocab)
    assert findings == []

    # Malformed JSON
    raw_bad_json = RawResult(
        input_path="/path/bad",
        exit_code=0,
        stdout="{corrupted json...",
        stderr="",
        duration_s=0.01,
    )
    findings2 = adapter.normalise(raw_bad_json, vocab)
    assert findings2 == []
