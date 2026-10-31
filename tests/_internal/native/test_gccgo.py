"""gccgo tests: symbol decoding (GCC `names.cc`), `.go_export` packages, `..import` names.

Real-binary checks live in experiment_optimization_do (gccgo 13, -O0 to -Os,
LTO, stripped, dynamic); these synthetic objects run anywhere.
"""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.native.api_markers import find_api_markers
from cbom_binary_scanner._internal.native.gccgo import decode_symbol, is_gccgo_binary, read_names
from cbom_binary_scanner._internal.native.go_pclntab import (
    GoNames,
    GoNameSource,
    read_go_names,
    scan_go_symbols,
)
from cbom_binary_scanner._internal.native.placement import image_bytes

from ._elf_builder import STT_FUNC, STT_OBJECT, ElfObject, Sym

_PROGBITS = 1
_ALLOC = 0x2

# Export data as gccgo writes it (export.cc): magic, package, pkgpath, then
# source-level declarations — here the `crypto.Hash` enum that used to read as SHA-3.
_EXPORT = (
    b'v3;\npackage crypto\npkgpath crypto\nimport io io "io"\n'
    b"const SHA3_224 <type 3> = 10 \nconst SHA3_256 <type 3> = 11 \n"
    b'v3;\npackage rsa\npkgpath crypto/rsa\nimport big math/big "math/big"\n'
)


def _gccgo_object(*, export: bytes = _EXPORT, symbols: list[Sym] | None = None) -> bytes:
    obj = ElfObject()
    obj.text(b"\x90" * 0x40)
    obj.rodata(b"\x00" * 0x40)
    obj.add(".go_export", _PROGBITS, data=export)
    obj.symbols = (
        symbols
        if symbols is not None
        else [
            Sym("crypto_1rsa.GenerateKey", ".text", 0x00, 0x10, STT_FUNC),
            Sym("crypto_1aes.aesCipherGCM.NewGCM", ".text", 0x10, 0x10, STT_FUNC),
            Sym("crypto_1des..types", ".rodata", 0x00, 0x10, STT_OBJECT),
            Sym("crypto_1tls..import", ".text", 0x20, 0x10, STT_FUNC),
            Sym("main.main", ".text", 0x30, 0x10, STT_FUNC),
        ]
    )
    return obj.build()


@pytest.mark.parametrize(
    ("mangled", "decoded"),
    [
        # names.cc's table: `_1` is `/`, `_0` is `.`, `__` is `_`, and so on.
        ("crypto_1rsa.GenerateKey", "crypto/rsa.GenerateKey"),
        ("golang_0org_1x_1crypto_1chacha20.New", "golang.org/x/crypto/chacha20.New"),
        ("crypto_1sha512.New512__224", "crypto/sha512.New512_224"),
        ("pkg.T_8x_9_6_7_2_3_4_5_a_b_c", 'pkg.T(x)[]*,{}" ;'),
        ("pkg.x_x41_u00e9_U0001f600", "pkg.xAé\U0001f600"),
        # An underscore not followed by an escape stays as it is.
        ("pkg.a_zb", "pkg.a_zb"),
    ],
)
def test_symbols_decode_by_the_gcc_11_rules(mangled: str, decoded: str) -> None:
    assert decode_symbol(mangled) == decoded


def test_symbols_decode_by_the_gcc_9_and_10_rules() -> None:
    """GCC 9/10 symbol scheme (seen in real GCC 9.5 and 10.5 builds)."""
    assert decode_symbol("crypto..z2frsa.GenerateKey", legacy=True) == "crypto/rsa.GenerateKey"
    assert decode_symbol("pkg..u00e9", legacy=True) == "pkgé"


def test_basic_names_are_kept_and_compiler_bookkeeping_is_not() -> None:
    names = read_names(_gccgo_object())

    assert "crypto/rsa.GenerateKey" in names.functions
    assert "crypto/aes.aesCipherGCM.NewGCM" in names.functions
    assert not any(".." in name for name in names.functions)  # `..types`, `..import`


def test_the_package_list_reads_export_headers_and_initialisers_only() -> None:
    packages = read_names(_gccgo_object()).packages

    assert "crypto/rsa" in packages  # export data `pkgpath`
    assert "crypto/tls" in packages  # `crypto_1tls..import`
    assert "math/big" not in packages  # named only by an `import` line of another block
    assert "io" not in packages


def test_a_stripped_build_still_lists_its_packages() -> None:
    names = read_go_names(_gccgo_object(symbols=[]))

    assert names is not None
    assert names.functions == ()
    assert set(names.packages) == {"crypto", "crypto/rsa"}


def test_gccgo_is_recognised_by_its_export_data_and_nothing_else_is() -> None:
    plain = ElfObject()
    plain.text(b"\x90" * 0x10)

    assert is_gccgo_binary(_gccgo_object())
    assert not is_gccgo_binary(plain.build())
    assert read_go_names(plain.build()) is None


def test_the_go_package_mapping_reads_gccgo_names_as_it_reads_pclntab() -> None:
    hits = {hit.package: hit for hit in scan_go_symbols(_gccgo_object())}

    assert hits["crypto/rsa"].registry_ref == "rsa"
    assert hits["crypto/rsa"].source is GoNameSource.GCCGO_SYMBOLS
    assert hits["crypto/rsa"].function == "crypto/rsa.GenerateKey"
    # The AES-bound GCM constructor names cipher and mode together.
    gcm = hits["crypto/aes.aesCipherGCM.NewGCM"]
    assert (gcm.registry_ref, gcm.mode) == ("aes", "gcm")
    # Known only from the package list: a package hit with no function.
    assert hits["crypto/tls"].source is GoNameSource.GCCGO_PACKAGES
    assert hits["crypto/tls"].function is None
    assert hits["crypto/tls"].function_count == 0


def test_a_mode_is_reported_only_where_go_binds_it_to_a_cipher() -> None:
    """A mode is reported only where Go ties it to a cipher (`NewCBCEncrypter` takes any cipher)."""
    names = GoNames(
        functions=(
            "crypto/aes.(*aesCipherGCM).NewGCM",  # gc, pointer receiver
            "crypto/tls.cipherAES",
            "crypto/cipher.NewCBCEncrypter",
            "crypto/cipher.NewGCM",
        ),
        function_source=GoNameSource.PCLNTAB,
    )
    bound = {(h.registry_ref, h.mode) for h in scan_go_symbols(b"", names) if h.mode}

    assert bound == {("aes", "gcm"), ("aes", "cbc")}


def test_a_receiver_matches_whichever_way_the_toolchain_spells_it() -> None:
    gc = GoNames(
        functions=("crypto/tls.(*Conn).readClientHello",), function_source=GoNameSource.PCLNTAB
    )
    gccgo = GoNames(
        functions=("crypto/tls.Conn.readClientHello",), function_source=GoNameSource.GCCGO_SYMBOLS
    )

    for names in (gc, gccgo):
        assert names.links("crypto/tls.Conn.readClientHello")
        assert names.links("crypto/tls")
        assert not names.links("crypto/tls.Conn.read")  # a prefix of a name is not the name
        assert not names.links("crypto/des")


def test_export_data_is_not_program_image_so_its_names_are_not_markers() -> None:
    """`.go_export` names (e.g. the `SHA3_224` enum) are not markers."""
    in_export = _gccgo_object()
    obj = ElfObject()
    obj.rodata(b"\x00SHA3_224\x00")
    in_image = obj.build()

    assert "sha3" not in {hit.registry_ref for hit in find_api_markers(in_export)}
    assert "sha3" in {hit.registry_ref for hit in find_api_markers(in_image)}


def test_image_bytes_keep_loaded_sections_and_symbol_names_only() -> None:
    obj = ElfObject()
    obj.rodata(b"LOADED_DATUM")
    obj.add(".comment", _PROGBITS, data=b"GCC: COMPILER_BANNER")
    obj.add(".mapped", _PROGBITS, flags=_ALLOC, data=b"ALSO_LOADED")
    obj.symbols = [Sym("a_symbol_name", ".rodata", 0, 4, STT_OBJECT)]
    image = image_bytes(obj.build())

    assert image is not None
    assert b"LOADED_DATUM" in image
    assert b"ALSO_LOADED" in image
    assert b"a_symbol_name" in image  # `.strtab`: not loaded, but the symbols' names
    assert b"COMPILER_BANNER" not in image
