"""`native/symbol_table.py` (W1b P3): the names a binary's own symbol tables
hold — never identifier-shaped strings from elsewhere in the file — and
scan-time attribution over them in `metadata.py`."""

from __future__ import annotations

from pathlib import Path

import pytest

from cbom_binary_scanner._internal.evidence import hypothesis_name
from cbom_binary_scanner._internal.native.metadata import analyze_native_metadata
from cbom_binary_scanner._internal.native.symbol_rules import attribute_symbol_table
from cbom_binary_scanner._internal.native.symbol_table import symbol_table

_NATIVE = Path(__file__).parent.parent.parent / "fixtures" / "native"
_MANAGED = Path(__file__).parent.parent.parent / "fixtures" / "managed" / "dotnet_dll"


def test_reads_an_archive_index_and_its_members_symbol_tables() -> None:
    table = symbol_table((_NATIVE / "libcrypto_openssl_3_5_8_x86_64.a").read_bytes())
    assert table.source == "archive"
    assert "EVP_EncryptInit_ex" in table.names


def test_reads_a_shared_objects_dynamic_symbols() -> None:
    table = symbol_table((_NATIVE / "libexample_elf_x86_64.so").read_bytes())
    assert table.source == "elf"
    assert table.names


def test_reads_a_pe_import_table() -> None:
    table = symbol_table((_MANAGED / "CryptoUsage.dll").read_bytes())
    assert table.source == "pe"
    assert "_CorDllMain" in table.names


def test_strings_outside_a_symbol_table_are_not_symbols() -> None:
    # The whole point: a name in help text or a name table proves nothing.
    assert symbol_table(b"usage: --cipher twofish_ecb_encrypt\x00").names == frozenset()


@pytest.mark.parametrize(
    "blob",
    [b"\x7fELF" + b"\x02\x01\x01" + b"\xff" * 57, b"MZ" + b"\x00" * 10, b"!<arch>\ngarbage"],
)
def test_malformed_input_yields_fewer_names_never_an_exception(blob: bytes) -> None:
    symbol_table(blob)


@pytest.mark.parametrize(
    "name",
    [
        "SHELL32_VerifySaferTrust",  # Windows SAFER policy API, not the SAFER cipher
        "PssCaptureSnapshot",  # Windows process snapshots, not RSA-PSS
        "BCryptEncrypt",  # Windows CNG's namespace, not the bcrypt hash
        "internal/chacha8rand.block",  # Go's runtime generator: the Go mapping's job
        "runtime.aeshash",
    ],
)
def test_names_measured_as_false_attributions_stay_unattributed(name: str) -> None:
    assert attribute_symbol_table([name]) == []


def test_arc4random_is_a_random_source_not_rc4() -> None:
    assert attribute_symbol_table(["arc4random_buf"]) == [("csprng", "arc4random_buf")]


def test_gcc_local_clones_keep_their_function_name() -> None:
    assert attribute_symbol_table(["myapp_twofish_ecb_encrypt.isra.0"]) == [
        ("twofish-ecb", "myapp_twofish_ecb_encrypt")
    ]


def test_one_record_per_algorithm_and_channel() -> None:
    # Before W1b a library naming RSA in 223 symbols produced 223 records.
    data = b"\x00RSA_generate_key_ex\x00RSA_public_encrypt\x00RSA_private_decrypt\x00"
    rsa = [
        e
        for e in analyze_native_metadata(data, "x", ("x",)).evidence
        if hypothesis_name(e.hypothesis) == "rsa"
    ]
    assert len(rsa) == 1
    assert rsa[0].detection_method is not None and "(+" in rsa[0].detection_method
