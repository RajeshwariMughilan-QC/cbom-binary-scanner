"""Adapters package for normalizing detection tools."""

from .base import Adapter, RawResult
from .cbom_scan import CbomScanAdapter
from .capa import CapaAdapter
from .yara_findcrypt import YaraFindcryptAdapter
from .signsrch import SignsrchAdapter

__all__ = [
    "Adapter",
    "RawResult",
    "CbomScanAdapter",
    "CapaAdapter",
    "YaraFindcryptAdapter",
    "SignsrchAdapter",
]
