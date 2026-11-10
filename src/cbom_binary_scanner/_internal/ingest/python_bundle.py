"""The parts of a Python bundle executable, for extraction (dossier 0024, section 3.2 / 3.3).

PyInstaller: the CArchive's scripts and modules and the PYZ's modules become `.pyc` members
(the build's magic prepended, `python/pyinstaller.py`), named
`<archive entry>/<package path>.pyc` so the module name survives (`PYZ-00.pyz/app/crypto.pyc`,
a package `app/__init__.pyc`); `b` (native) and `x` (data) entries become members under their
own names, for the native and configuration scanners.

Nuitka onefile: the payload's files (`python/nuitka.py`) become members under their names.

Every member of a bundle -- and the executable itself -- carries the bundle's kind as its
`runtime`, so the pipeline can mark the interpreter's and bundled libraries' algorithms as
runtime-provided (decision 5) and read the bundle's standard library as the runtime's.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass

from cbom_binary_scanner._internal.python.errors import PythonFormatError
from cbom_binary_scanner._internal.python.pyinstaller import read_bundle

PYINSTALLER = "pyinstaller"
NUITKA = "nuitka"
# PyInstaller's zip of the standard-library modules the interpreter needs to start (encodings,
# codecs, collections ...): the runtime's own code, no application's (decision 5). Scanned as a
# member it went to the jar reader and was reported as a class parse failure (yt-dlp, mitmproxy).
BOOT_LIBRARY = "base_library.zip"


@dataclass(frozen=True)
class BundlePart:
    name: str  # containment name below the executable
    module: str  # dotted module name for a .pyc part; "" otherwise
    load: Callable[[], bytes]
    entry: bool = False  # a PyInstaller script entry: where the program starts (dossier 0027)


@dataclass
class BundleParts:
    kind: str
    detail: str
    parts: list[BundlePart]
    problems: list[str]
    encrypted: bool = False


def module_path(name: str, kind: str) -> str:
    """`app.crypto` -> `app/crypto.pyc`; a package -> `app/__init__.pyc`."""
    base = name.replace(".", "/")
    return f"{base}/__init__.pyc" if kind == "package" else f"{base}.pyc"


def module_from_path(name: str) -> tuple[str, bool]:
    """The inverse of `module_path` for a member's last containment name:
    `PYZ-00.pyz/app/__init__.pyc` -> (`app`, package)."""
    inner = name.split("/", 1)[1] if ".pyz/" in name else name
    inner = inner.removesuffix(".pyc")
    if inner.endswith("/__init__"):
        return inner.removesuffix("/__init__").replace("/", "."), True
    return inner.replace("/", "."), False


def pyinstaller_parts(data: bytes) -> BundleParts | None:
    bundle = read_bundle(data)
    if bundle is None:
        return None
    parts: list[BundlePart] = []

    def constant(blob: bytes) -> Callable[[], bytes]:
        return lambda: blob

    for module in bundle.modules():
        prefix = "" if module.container == "carchive" else f"{module.container}/"
        name = prefix + module_path(module.name, module.kind)
        parts.append(
            BundlePart(name, module.name, constant(module.pyc), entry=module.kind == "script")
        )
    boot_library = False
    for file in bundle.files():
        if file.name == BOOT_LIBRARY:
            boot_library = True
            continue
        parts.append(BundlePart(file.name, "", constant(file.data)))
    version = bundle.archive.python_version
    shown = f"Python {version[0]}.{version[1]}" if version else "Python version unknown"
    detail = (
        f"PyInstaller archive ({shown}, {bundle.archive.python_library or 'no library name'}): "
        f"{sum(1 for p in parts if p.module)} modules, {sum(1 for p in parts if not p.module)} "
        "bundled files"
        + (
            f"; {BOOT_LIBRARY} (the interpreter's boot standard library) not scanned"
            if boot_library
            else ""
        )
    )
    return BundleParts(PYINSTALLER, detail, parts, list(bundle.problems), bundle.encrypted)


def bundle_parts(data: bytes) -> BundleParts | None:
    """The bundle in an executable's bytes, or None. Malformed bundles give None and never
    raise: the executable is then scanned as the native file it also is."""
    try:
        found = pyinstaller_parts(data)
        if found is not None:
            return found
        from cbom_binary_scanner._internal.python.nuitka import nuitka_parts

        return nuitka_parts(data)
    except PythonFormatError:
        return None


def iter_parts(parts: BundleParts) -> Iterator[tuple[BundlePart, bytes]]:
    for part in parts.parts:
        yield part, part.load()
