"""Tool adapters.  `all_adapters()` returns every adapter class instance; availability is checked by the runner."""
import importlib

_MODULES = [
    ("cbom_scan", "CbomScanAdapter"), ("capa", "CapaAdapter"), ("yara_findcrypt", "YaraFindcryptAdapter"), ("signsrch", "SignsrchAdapter"),
    ("cbomkit_theia", "CbomkitTheiaAdapter"), ("java_sast", "CryptoAnalysisAdapter"), ("java_sast", "CryptoGuardAdapter"),
    ("mobsf", "MobsfAdapter"), ("ssh_audit", "SshAuditAdapter"), ("testssl_sslyze", "SslyzeAdapter"), ("testssl_sslyze", "TestsslAdapter"), ("syft", "SyftAdapter"), ("cve_bin_tool", "CveBinToolAdapter"),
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
