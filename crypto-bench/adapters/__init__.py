"""Scanner adapters: bin-analyzer (ours) and qdrishti-binary.  `all_adapters()` returns both; availability is checked by the runner."""
import importlib

# The two scanners compared (DECISIONS D4): our scanner as shipped in the QDrishti image, and QDrishti's own binary-scan.
_MODULES = [
    ("bin_analyzer", "BinAnalyzerAdapter"),
    ("qdrishti_binary", "QdrishtiBinaryAdapter"),
]


def all_adapters():
    out = []
    for mod, cls in _MODULES:
        try:
            m = importlib.import_module(f"adapters.{mod}")
        except ModuleNotFoundError as e:
            if e.name != f"adapters.{mod}":
                raise
            continue
        out.append(getattr(m, cls)())
    return out


def by_name(names):
    sel = {n.strip().lower() for n in names}
    return [a for a in all_adapters() if a.name.lower() in sel]
