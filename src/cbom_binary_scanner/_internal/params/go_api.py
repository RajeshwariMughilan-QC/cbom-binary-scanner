"""Go's public crypto API, read from Go's own per-release listings (`api/go1*.txt`).

Used where a rule meets the API it describes -- by `scripts/generate_go_param_rules.py` (to name
the linker symbol of a method correctly) and by `params/validate.py` (a rule naming a function
Go does not have is a mistake). Never at scan time: the listings are vendored, not shipped.

A listing line is one of:

    pkg crypto/rsa, func GenerateKey(io.Reader, int) (*PrivateKey, error)
    pkg crypto/ecdh, method (*PrivateKey) ECDH(*PublicKey) ([]uint8, error) #52221
    pkg crypto/pbkdf2, func Key[$0 hash.Hash](func() $0, string, []uint8, int, int) ([]uint8, error)
    pkg crypto/ecdh, type Curve interface, GenerateKey(io.Reader) (*PrivateKey, error)
    pkg crypto/tls, type Config struct, CurvePreferences []CurveID
    pkg crypto/tls, const X25519MLKEM768 = 4588

`#52221` is the Go issue that added the API; `//deprecated` marks a deprecation. Both are dropped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_LINE = re.compile(r"^pkg (?P<pkg>[\w./]+)(?: \([^)]*\))?, (?P<rest>.*)$")
_FUNC = re.compile(r"^func (?P<name>\w+)(?P<tparams>\[[^\]]*\])?(?P<params>\(.*)$")
_METHOD = re.compile(r"^method \((?P<recv>\*?\w+)\) (?P<name>\w+)(?P<params>\(.*)$")
_IFACE = re.compile(r"^type (?P<type>\w+) interface, (?P<name>\w+)(?P<params>\(.*)$")
_FIELD = re.compile(r"^type (?P<type>\w+) struct, (?P<name>\w+) (?P<ftype>.+)$")
_VAR = re.compile(r"^var (?P<name>\w+) (?P<vtype>.+)$")
_TYPE = re.compile(r"^type (?P<type>\w+) (?P<kind>interface|struct|\S+)")


@dataclass(frozen=True)
class GoFunc:
    """A function or method: `receiver` is `*PrivateKey`, `PrivateKey` or empty."""

    package: str
    name: str
    receiver: str
    params: tuple[str, ...]
    generic: bool
    since: str

    @property
    def symbol(self) -> str:
        """The linker's name for it: `crypto/ecdh.(*PrivateKey).ECDH`, `crypto/rsa.GenerateKey`."""
        if not self.receiver:
            return f"{self.package}.{self.name}"
        if self.receiver.startswith("*"):
            return f"{self.package}.({self.receiver}).{self.name}"
        return f"{self.package}.{self.receiver}.{self.name}"


@dataclass
class GoApi:
    funcs: dict[str, GoFunc] = field(default_factory=dict)  # by symbol
    interface_methods: dict[tuple[str, str, str], tuple[str, ...]] = field(default_factory=dict)
    type_kinds: dict[tuple[str, str], str] = field(default_factory=dict)  # (pkg, type) -> kind
    struct_fields: dict[tuple[str, str, str], str] = field(default_factory=dict)
    packages: set[str] = field(default_factory=set)
    variables: dict[str, str] = field(default_factory=dict)  # `crypto/rand.Reader` -> its type

    def package_named(self, short: str) -> str | None:
        """`ecdh` -> `crypto/ecdh` (unique among the crypto packages, or None)."""
        found = [p for p in self.packages if p.rsplit("/", 1)[-1] == short]
        return found[0] if len(found) == 1 else None

    def methods_of(self, package: str, type_name: str, name: str) -> list[GoFunc]:
        bare = type_name.lstrip("*")
        return [
            f
            for f in self.funcs.values()
            if f.package == package and f.name == name and f.receiver.lstrip("*") == bare
        ]


def _parenthesised(text: str) -> str:
    """The contents of the parenthesis `text` starts with, nesting respected."""
    depth = 0
    for i, ch in enumerate(text):
        depth += ch == "("
        depth -= ch == ")"
        if depth == 0:
            return text[1:i]
    return text[1:]


def split_params(text: str) -> tuple[str, ...]:
    """Top-level comma split: `func() $0, string, []uint8` -> three parameters."""
    out, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            out.append(text[start:i].strip())
            start = i + 1
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return tuple(out)


def _release_order(path: Path) -> tuple[int, int]:
    match = re.match(r"go1(?:\.(\d+))?\.", path.name)
    return (1, int(match.group(1) or 0)) if match else (99, 0)


def load_go_api(api_dir: Path) -> GoApi:
    """Read every `go1*.crypto.txt` in release order; `since` is the first release listing it."""
    api = GoApi()
    for path in sorted(api_dir.glob("go1*.crypto.txt"), key=_release_order):
        major, minor = _release_order(path)
        release = f"go{major}.{minor}" if minor else "go1"
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = re.sub(r"(\s+(#\d+|//deprecated))+\s*$", "", raw.strip())
            m = _LINE.match(line)
            if not m:
                continue
            pkg, rest = m.group("pkg"), m.group("rest")
            api.packages.add(pkg)
            if fm := _FUNC.match(rest):
                f = GoFunc(
                    pkg,
                    fm.group("name"),
                    "",
                    split_params(_parenthesised(fm.group("params"))),
                    fm.group("tparams") is not None,
                    release,
                )
                api.funcs.setdefault(f.symbol, f)
            elif mm := _METHOD.match(rest):
                f = GoFunc(
                    pkg,
                    mm.group("name"),
                    mm.group("recv"),
                    split_params(_parenthesised(mm.group("params"))),
                    False,
                    release,
                )
                api.funcs.setdefault(f.symbol, f)
            elif im := _IFACE.match(rest):
                key = (pkg, im.group("type"), im.group("name"))
                api.interface_methods.setdefault(
                    key, split_params(_parenthesised(im.group("params")))
                )
                api.type_kinds[(pkg, im.group("type"))] = "interface"
            elif sm := _FIELD.match(rest):
                api.struct_fields.setdefault(
                    (pkg, sm.group("type"), sm.group("name")), sm.group("ftype")
                )
                api.type_kinds[(pkg, sm.group("type"))] = "struct"
            elif vm := _VAR.match(rest):
                api.variables.setdefault(f"{pkg}.{vm.group('name')}", vm.group("vtype"))
            elif tm := _TYPE.match(rest):
                api.type_kinds.setdefault((pkg, tm.group("type")), tm.group("kind"))
    return api


# Knowledge-base decision points whose call has arguments, none of which chooses a parameter
# the schema records -- and why. Read by scripts/param_api_coverage.py; a call taking no
# arguments, or only an io.Reader (randomness), needs no entry.
_CIPHER_FROM_BLOCK = "the cipher and key size come from the Block argument (a linked rule)"
_MODE_IV = _CIPHER_FROM_BLOCK + "; the IV is one block long"
_TLS_CONFIG = "the *Config argument is read by the crypto/tls.Config struct rule"
_SEED = "the seed is fixed at 32 bytes; the call names the algorithm"
_JWT_PARSE = (
    "the algorithm comes from the token's header at run time and the key from the Keyfunc; "
    "the binary holds no value for it"
)
NO_PARAMETER: dict[str, str] = {
    "crypto/cipher.NewGCM": _CIPHER_FROM_BLOCK,
    "crypto/cipher.NewGCMWithRandomNonce": _CIPHER_FROM_BLOCK,
    "crypto/cipher.NewCBCEncrypter": _MODE_IV,
    "crypto/cipher.NewCBCDecrypter": _MODE_IV,
    "crypto/cipher.NewCTR": _MODE_IV,
    "crypto/cipher.NewOFB": _MODE_IV,
    "crypto/cipher.NewCFBEncrypter": _MODE_IV,
    "crypto/cipher.NewCFBDecrypter": _MODE_IV,
    "crypto/ed25519.NewKeyFromSeed": _SEED,
    "golang.org/x/crypto/ed25519.NewKeyFromSeed": _SEED,
    "crypto/dsa.GenerateKey": "the sizes are in the *PrivateKey's Parameters (GenerateParameters)",
    "crypto/tls.Dial": _TLS_CONFIG,
    "crypto/tls.DialWithDialer": _TLS_CONFIG,
    "crypto/tls.Listen": _TLS_CONFIG,
    "crypto/tls.Client": _TLS_CONFIG,
    "crypto/tls.Server": _TLS_CONFIG,
    "crypto/tls.NewListener": _TLS_CONFIG,
    "golang.org/x/crypto/chacha20poly1305.New": "the key is fixed at 32 bytes",
    "golang.org/x/crypto/chacha20poly1305.NewX": "the key is fixed at 32 bytes",
    "golang.org/x/crypto/blake2b.New256": "the key is an optional MAC key; the size is the name",
    "golang.org/x/crypto/blake2b.New512": "the key is an optional MAC key; the size is the name",
    "golang.org/x/crypto/blake2s.New256": "the key is an optional MAC key; the size is the name",
    "golang.org/x/crypto/cast5.NewCipher": "the key is fixed at 16 bytes",
    **{
        f"github.com/golang-jwt/jwt{v}.{f}": _JWT_PARSE
        for v in ("", "/v4", "/v5")
        for f in ("Parse", "ParseWithClaims")
    },
}
