"""ELF linked libraries and imports, as read by the image model.

Fixture `libexample_elf_x86_64.so`: gcc build of a printf call (in the
corpus Dockerfile environment); readelf shows `DT_NEEDED libc.so.6` and an
import of `puts`.
"""

from __future__ import annotations

from pathlib import Path

from cbom_binary_scanner._internal.native.binary_image import read_image

FIXTURE = Path(__file__).parent.parent.parent / "fixtures" / "native" / "libexample_elf_x86_64.so"
FIXTURE_32 = FIXTURE.with_name("libexample_elf_i386.so")


def test_real_elf_shared_library_needed_libraries() -> None:
    image = read_image(FIXTURE.read_bytes())
    assert image is not None
    assert "libc.so.6" in image.needed_libraries


def test_real_elf_shared_library_imported_symbols() -> None:
    image = read_image(FIXTURE.read_bytes())
    assert image is not None
    assert "puts" in image.imported_names


def test_real_32bit_elf_shared_library_needed_libraries_and_imports() -> None:
    """ELF32 libraries and imports are read (header fields at 46/48/50, not 42).

    Fixture: `gcc -m32 -O2 -fPIC -shared` of a printf call (i386, `libc.so.6`, `puts`)."""
    image = read_image(FIXTURE_32.read_bytes())

    assert image is not None
    assert not image.is64
    assert image.needed_libraries == ("libc.so.6",)
    assert "puts" in image.imported_names


def test_non_elf_bytes_are_no_image() -> None:
    assert read_image(b"not an ELF file at all") is None


def test_truncated_elf_header_is_no_image_not_an_exception() -> None:
    assert read_image(b"\x7fELF\x02\x01\x01\x00") is None


def test_an_elf_with_no_section_table_still_names_its_libraries() -> None:
    """With no section table (packers, `sstrip`), libraries come from `PT_DYNAMIC`."""
    mutated = bytearray(FIXTURE.read_bytes())
    mutated[60:62] = (0).to_bytes(2, "little")
    image = read_image(bytes(mutated))
    assert image is not None
    assert image.sections == ()
    assert image.needed_libraries == ("libc.so.6",)
    assert "puts" in image.imported_names
