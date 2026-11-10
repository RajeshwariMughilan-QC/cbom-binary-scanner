"""Call facts from bytecode: host-compiled sources, other interpreters' bytecode for the same
source (must give the same facts), and hand-assembled call shapes of every version."""

from __future__ import annotations

import base64
import json
import marshal
import subprocess
import sys

import pytest

from cbom_binary_scanner._internal.python.errors import PythonFormatError
from cbom_binary_scanner._internal.python.facts import (
    Const,
    Ref,
    Result,
    Seq,
    Unknown,
    code_facts,
    values,
)
from cbom_binary_scanner._internal.python.marshal_reader import load_code
from tests._internal.python.builders import Code, Raw, assemble
from tests._internal.python.test_disasm import _interpreters

HOST = (sys.version_info[0], sys.version_info[1])

CRYPTO = """
import hashlib as h, ssl
import Crypto.Cipher.AES as A
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
from .sib import helper
from ..up import far
KEY = 2048
MODE = A.MODE_GCM
def make(flag):
    k = rsa.generate_private_key(public_exponent=65537, key_size=KEY)
    d = h.pbkdf2_hmac("sha256", b"pw", b"saltsalt", 600000)
    c = A.new(b"0123456789abcdef", MODE, nonce=b"123456789012")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE+AESGCM")
    x = h.sha256(b"a" if flag else b"bb").hexdigest()
    helper(1, (2, "three"), None, 1.5, True)
    far()
    h.new(*flag)
    return hashes.Hash(hashes.SHA256())
"""


def _host_facts(source: str, module: str = "app.crypto", **kw: object) -> list[dict[str, object]]:
    co = compile(source, "x.py", "exec", dont_inherit=True)
    return code_facts(load_code(marshal.dumps(co), HOST), module, **kw)  # type: ignore[arg-type]


def _by_callee(facts: list[dict[str, object]]) -> dict[str, dict[str, object]]:
    return {str(f["callee"]): f for f in facts}


def test_host_crypto_facts() -> None:
    facts = _by_callee(_host_facts(CRYPTO))
    rsa_fact = facts["cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key"]
    assert rsa_fact["caller"] == "app.crypto:make"
    assert rsa_fact["module"] == "app.crypto"
    assert rsa_fact["args"] == []
    assert rsa_fact["kwargs"] == {"public_exponent": [{"int": 65537}], "key_size": [{"int": 2048}]}
    assert rsa_fact["line"] == 11
    assert facts["hashlib.pbkdf2_hmac"]["args"] == [
        [{"str": "sha256"}],
        [{"len": 2}],
        [{"len": 8}],
        [{"int": 600000}],
    ]
    aes = facts["Crypto.Cipher.AES.new"]
    assert aes["args"] == [[{"len": 16}], [{"name": "Crypto.Cipher.AES.MODE_GCM"}]]
    assert aes["kwargs"] == {"nonce": [{"len": 12}]}
    ctx = facts["ssl.SSLContext"]
    assert ctx["args"] == [[{"name": "ssl.PROTOCOL_TLS_CLIENT"}]]
    store = facts["ssl.SSLContext.minimum_version="]
    assert store["kind"] == "store"
    assert store["receiver"] == ctx["site"]
    assert store["args"] == [[{"name": "ssl.TLSVersion.TLSv1_2"}]]
    ciphers = facts["ssl.SSLContext.set_ciphers"]
    assert ciphers["receiver"] == ctx["site"]
    assert ciphers["args"] == [[{"str": "ECDHE+AESGCM"}]]
    assert facts["hashlib.sha256"]["args"] == [[]]  # two different constants merged: unknown
    assert facts["hashlib.sha256.hexdigest"]["receiver"] == facts["hashlib.sha256"]["site"]
    assert facts["app.sib.helper"]["args"] == [
        [{"int": 1}],
        [{"tuple": [[{"int": 2}], [{"str": "three"}]]}],
        [{"none": True}],
        [{"float": 1.5}],
        [{"bool": True}],
    ]
    assert not any("far" in k for k in facts)  # `..up` from `app.crypto`: beyond the top
    assert facts["hashlib.new"]["unpacked"] is True
    sha = facts["cryptography.hazmat.primitives.hashes.SHA256"]
    assert facts["cryptography.hazmat.primitives.hashes.Hash"]["args"] == [
        [{"site": sha["site"][0]}, {"call": "cryptography.hazmat.primitives.hashes.SHA256"}]  # type: ignore[index]
    ]
    assert "print" not in facts


def test_relative_imports_and_packages() -> None:
    src = "from . import a\nfrom .b import c\nfrom ... import z\na.f()\nc()\nz()\n"
    pkg = _by_callee(_host_facts(src, "p.q", is_package=True))
    assert {"p.q.a.f", "p.q.b.c"} <= set(pkg)
    mod = _by_callee(_host_facts(src, "p.q"))
    assert {"p.a.f", "p.b.c"} <= set(mod)
    assert not any(k.endswith(".z") or k == "z" for k in mod)  # beyond the top: unresolved
    bare = _by_callee(_host_facts("from .x import y\ny()\n", ""))
    assert bare == {}


def test_watched_and_builtin_and_module_names() -> None:
    src = "import hashlib\ndef helper(n):\n    return n\nhelper(2)\nlen('x')\nhashlib.md5()\n"
    everything = _by_callee(_host_facts(src, "m", watched=lambda name: True))
    assert {"m.helper", "len", "hashlib.md5"} <= set(everything)
    only = _by_callee(_host_facts(src, "m", watched=lambda name: name == "len"))
    assert set(only) == {"len"}
    assert set(_by_callee(_host_facts(src, "m"))) == {"hashlib.md5"}


def test_globals_rebound_or_stored_twice_are_unknown() -> None:
    src = (
        "import hashlib\nN = 1\nN = 2\nM = 5\nS = 7\n"
        "def f():\n    global M\n    M = 3\n"
        "def g():\n    hashlib.new('x', N, M, S)\n"
        "try:\n    from Crypto.Cipher import AES\nexcept ImportError:\n"
        "    from Cryptodome.Cipher import AES\n"
        "def k():\n    AES.new(b'k')\n"
    )
    facts = _by_callee(_host_facts(src, "m"))
    assert facts["hashlib.new"]["args"] == [[{"str": "x"}], [], [], [{"int": 7}]]
    assert not any(k.endswith("AES.new") for k in facts)


def test_locals_stored_once_and_classes() -> None:
    src = (
        "import hashlib\n"
        "class C:\n"
        "    ALG = 'sha1'\n"
        "    def m(self):\n"
        "        alg = 'sha256'\n"
        "        size = 1\n"
        "        size = 2\n"
        "        return hashlib.new(alg, size)\n"
        "    hashlib.new(ALG)\n"
        "def outer():\n"
        "    import hashlib as hl\n"
        "    def inner():\n"
        "        return hl.md5()\n"
        "    return inner\n"
        "def outer():\n"
        "    return hashlib.sha1()\n"
    )
    facts = _host_facts(src, "m")
    by_caller = {(str(f["caller"]), str(f["callee"])): f for f in facts}
    assert by_caller[("m:C.m", "hashlib.new")]["args"] == [[{"str": "sha256"}], []]
    assert by_caller[("m:C", "hashlib.new")]["args"] == [[{"str": "sha1"}]]
    assert ("m:outer#2", "hashlib.sha1") in by_caller
    assert not any(c == "hl.md5" or c.endswith("md5") for _, c in by_caller)  # a closure


def test_values_of_every_kind() -> None:
    assert values(Const(frozenset({2, 1}), "frozenset")) == [
        {"tuple": [[{"int": 1}], [{"int": 2}]]}
    ]
    assert values(Const(object(), "object")) == []
    assert values(Ref("a.b", "import", 3)) == [{"name": "a.b"}, {"site": 3}]
    assert values(Result("a.f", 4, "import")) == [{"site": 4}, {"call": "a.f"}]
    assert values(Seq((Const(1, "int"), Unknown()))) == [{"tuple": [[{"int": 1}], []]}]
    assert values(Unknown()) == []


@pytest.mark.parametrize("argv", _interpreters() or [None], ids=lambda a: " ".join(a or ["none"]))
def test_other_interpreters_give_the_same_facts(argv: list[str] | None) -> None:
    if argv is None:
        pytest.skip("no other CPython 3.8-3.14 on PATH")
    script = (
        "import base64, json, marshal, sys\n"
        "co = compile(sys.stdin.read(), 'x.py', 'exec', dont_inherit=True)\n"
        "print(json.dumps({'v': list(sys.version_info[:2]),"
        " 'd': base64.b64encode(marshal.dumps(co)).decode()}))\n"
    )
    done = subprocess.run(  # noqa: S603 - a local interpreter, fixed script
        [*argv, "-I", "-c", script], input=CRYPTO, capture_output=True, text=True, check=True
    )
    dump = json.loads(done.stdout)
    theirs = code_facts(load_code(base64.b64decode(dump["d"]), tuple(dump["v"])), "app.crypto")

    def shape(facts: list[dict[str, object]]) -> list[tuple[object, ...]]:
        out: list[tuple[object, ...]] = []
        for f in facts:
            args = f["args"]
            assert isinstance(args, list)
            plain = [[v for v in a if "site" not in v] for a in args]  # sites are indices
            kwargs = json.dumps(f["kwargs"])
            out.append((f["caller"], f["callee"], f["line"], kwargs, bool(f["receiver"]), plain))
        return out

    assert shape(theirs) == shape(_host_facts(CRYPTO))


# --- hand-assembled call shapes ----------------------------------------------------------------

Ops = list[tuple[str, int | None]]


def _facts(
    version: tuple[int, int],
    ops: Ops,
    consts: list[object],
    names: tuple[str, ...],
    module: str = "m",
    **kw: object,
) -> list[dict[str, object]]:
    raw = Code(version, assemble(version, ops), consts=consts, names=names).dump()
    return code_facts(load_code(raw, version), module, **kw)  # type: ignore[arg-type]


IMPORT_HASHLIB: Ops = [("LOAD_CONST", 0), ("LOAD_CONST", 1), ("IMPORT_NAME", 0), ("STORE_NAME", 0)]


def test_35_keyword_pairs_and_star_calls() -> None:
    ops = [
        *IMPORT_HASHLIB,
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("LOAD_CONST", 2),
        ("LOAD_CONST", 3),
        ("LOAD_CONST", 4),
        ("CALL_FUNCTION", 1 | 1 << 8),
        ("POP_TOP", None),
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("LOAD_CONST", 2),
        ("LOAD_NAME", 2),
        ("LOAD_NAME", 2),
        ("CALL_FUNCTION_VAR_KW", 1),
        ("POP_TOP", None),
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("LOAD_CONST", 0),
        ("LOAD_CONST", 4),
        ("CALL_FUNCTION", 1 << 8),
        ("RETURN_VALUE", None),
    ]
    facts = _facts((3, 5), ops, [0, None, "sha256", "data", b"xy"], ("hashlib", "new", "rest"))
    assert facts[0]["callee"] == "hashlib.new"
    assert facts[0]["args"] == [[{"str": "sha256"}]]
    assert facts[0]["kwargs"] == {"data": [{"len": 2}]}
    assert facts[1]["unpacked"] is True
    assert facts[2]["kwargs"] == {}  # a non-str keyword name is not recorded


def test_36_call_function_kw_and_37_methods() -> None:
    ops = [
        *IMPORT_HASHLIB,
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("LOAD_CONST", 2),
        ("LOAD_CONST", 4),
        ("LOAD_CONST", 5),
        ("CALL_FUNCTION_KW", 2),
        ("RETURN_VALUE", None),
    ]
    consts: list[object] = [0, None, "sha256", "data", b"xy", ("data",)]
    (fact,) = _facts((3, 6), ops, consts, ("hashlib", "new"))
    assert fact["args"] == [[{"str": "sha256"}]] and fact["kwargs"] == {"data": [{"len": 2}]}
    ops = [
        *IMPORT_HASHLIB,
        ("LOAD_NAME", 0),
        ("LOAD_METHOD", 1),
        ("LOAD_CONST", 2),
        ("CALL_METHOD", 1),
        ("RETURN_VALUE", None),
    ]
    (fact,) = _facts((3, 7), ops, consts, ("hashlib", "new"))
    assert fact["callee"] == "hashlib.new" and fact["args"] == [[{"str": "sha256"}]]


def test_311_precall_kw_names_and_global_null() -> None:
    inner_ops: Ops = [
        ("RESUME", 0),
        ("LOAD_GLOBAL", 1),  # NULL + hashlib
        ("LOAD_ATTR", 1),
        ("LOAD_CONST", 1),
        ("LOAD_CONST", 2),
        ("KW_NAMES", 3),
        ("PRECALL", 2),
        ("CALL", 2),
        ("RETURN_VALUE", None),
    ]
    inner = Code(
        (3, 11),
        assemble((3, 11), inner_ops),
        consts=[None, "sha256", b"xy", ("data",)],
        names=("hashlib", "new"),
        name="f",
        flags=0x3,
    )
    ops = [
        *IMPORT_HASHLIB,
        ("PUSH_NULL", None),
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 2),
        ("PRECALL", 0),
        ("CALL", 0),
        ("POP_TOP", None),
        ("LOAD_CONST", 2),
        ("MAKE_FUNCTION", 0),
        ("STORE_NAME", 3),
        ("RETURN_VALUE", None),
    ]
    facts = _facts((3, 11), ops, [0, None, Raw(inner.dump())], ("hashlib", "x", "md5", "f"))
    assert [f["callee"] for f in facts] == ["hashlib.md5", "hashlib.new"]
    assert facts[1]["caller"] == "m:f"
    assert facts[1]["kwargs"] == {"data": [{"len": 2}]}


def test_313_call_kw_and_314_small_ints_and_star() -> None:
    ops = [
        *IMPORT_HASHLIB,
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 3),  # method load: hashlib.new, self
        ("LOAD_CONST", 2),
        ("LOAD_CONST", 3),
        ("LOAD_CONST", 4),
        ("CALL_KW", 2),
        ("POP_TOP", None),
        ("RETURN_VALUE", None),
    ]
    (fact,) = _facts((3, 13), ops, [0, None, "sha256", b"xy", ("data",)], ("hashlib", "new"))
    assert fact["callee"] == "hashlib.new" and fact["kwargs"] == {"data": [{"len": 2}]}
    ops = [
        ("LOAD_SMALL_INT", 0),
        ("LOAD_CONST", 0),
        ("IMPORT_NAME", 0),
        ("STORE_NAME", 0),
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 2),  # hashlib.new (plain attribute)
        ("PUSH_NULL", None),
        ("LOAD_SMALL_INT", 200),
        ("CALL", 1),
        ("POP_TOP", None),
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 2),
        ("PUSH_NULL", None),
        ("LOAD_NAME", 2),
        ("LOAD_CONST", 0),
        ("CALL_FUNCTION_EX", 0),
        ("RETURN_VALUE", None),
    ]
    facts = _facts((3, 14), ops, [None], ("hashlib", "new", "rest"))
    assert facts[0]["args"] == [[{"int": 200}]]
    assert facts[1]["unpacked"] is True and facts[1]["args"] == []


def test_310_stack_shuffles_and_branches() -> None:
    ops = [
        *IMPORT_HASHLIB,
        ("LOAD_CONST", 0),  # a spare value under the call, for ROT_FOUR
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("LOAD_CONST", 2),
        ("LOAD_CONST", 3),
        ("ROT_TWO", None),
        ("ROT_TWO", None),
        ("ROT_THREE", None),
        ("ROT_THREE", None),
        ("ROT_THREE", None),
        ("DUP_TOP_TWO", None),
        ("POP_TOP", None),
        ("POP_TOP", None),
        ("DUP_TOP", None),
        ("POP_TOP", None),
        ("ROT_FOUR", None),
        ("ROT_FOUR", None),
        ("ROT_FOUR", None),
        ("ROT_FOUR", None),
        ("CALL_FUNCTION", 2),
        ("POP_TOP", None),
        ("POP_TOP", None),
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("LOAD_NAME", 2),
        ("JUMP_IF_TRUE_OR_POP", 0),  # patched below to land on the CALL_FUNCTION
        ("LOAD_CONST", 2),
        ("CALL_FUNCTION", 1),
        ("ROT_N", 9),  # deeper than the stack: dropped
        ("RETURN_VALUE", None),
    ]
    jump = next(i for i, (name, _) in enumerate(ops) if name == "JUMP_IF_TRUE_OR_POP")
    ops[jump] = ("JUMP_IF_TRUE_OR_POP", jump + 2)  # 3.10: absolute, in code units
    facts = _facts((3, 10), ops, [0, None, "sha256", b"xy"], ("hashlib", "new", "flag"))
    assert facts[0]["args"] == [[{"str": "sha256"}], [{"len": 2}]]
    assert facts[1]["args"] == [[]]  # the flag or the constant: unknown


def test_unmodelled_and_handler_states_drop_the_stack() -> None:
    ops = [
        *IMPORT_HASHLIB,
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("SETUP_FINALLY", 2),
        ("LOAD_CONST", 2),  # handler target is the next instruction
        ("CALL_FUNCTION", 1),
        ("POP_TOP", None),
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("LOAD_CONST", 2),
        ("WITH_EXCEPT_START", None),  # not modelled: drops the stack
        ("CALL_FUNCTION", 1),
        ("RETURN_VALUE", None),
    ]
    facts = _facts((3, 9), ops, [0, None, "sha256"], ("hashlib", "new"))
    assert facts == []


def test_30_jump_if_false_keeps_the_value() -> None:
    ops = [
        *IMPORT_HASHLIB,
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("LOAD_CONST", 2),
        ("JUMP_IF_FALSE", 0),
        ("CALL_FUNCTION", 1),
        ("RETURN_VALUE", None),
    ]
    (fact,) = _facts((3, 0), ops, [0, None, "sha256"], ("hashlib", "new"))
    assert fact["args"] == [[{"str": "sha256"}]]


def test_for_iter_and_with_before_312() -> None:
    ops = [
        *IMPORT_HASHLIB,
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("LOAD_NAME", 2),
        ("GET_ITER", None),
        ("FOR_ITER", 4),  # exhausted: pops the iterator, lands on LOAD_CONST
        ("STORE_NAME", 3),
        ("JUMP_ABSOLUTE", 16),
        ("LOAD_CONST", 2),
        ("CALL_FUNCTION", 1),
        ("POP_TOP", None),
        ("LOAD_NAME", 2),
        ("SETUP_WITH", 0),  # the handler is the next instruction: its stack is unknown
        ("CALL_FUNCTION", 0),
        ("RETURN_VALUE", None),
    ]
    facts = _facts((3, 8), ops, [0, None, "sha256"], ("hashlib", "new", "it", "x"))
    assert [f["args"] for f in facts] == [[[{"str": "sha256"}]]]


def test_make_function_versions_and_classes() -> None:
    body = Code((3, 6), b"d\x00S\x00", consts=[None], name="K")
    ops = [
        *IMPORT_HASHLIB,
        ("LOAD_BUILD_CLASS", None),
        ("LOAD_CONST", 2),
        ("LOAD_CONST", 3),
        ("MAKE_FUNCTION", 0),
        ("LOAD_CONST", 3),
        ("CALL_FUNCTION", 2),
        ("STORE_NAME", 1),
        ("LOAD_NAME", 1),
        ("CALL_FUNCTION", 0),
        ("RETURN_VALUE", None),
    ]
    facts = _facts((3, 6), ops, [0, None, Raw(body.dump()), "K"], ("hashlib", "K"), watched=bool)
    assert [f["callee"] for f in facts] == ["m.K"]
    old = Code((3, 4), b"d\x00\x00S", consts=[None], name="g")
    ops = [("LOAD_CONST", 0), ("LOAD_CONST", 1), ("MAKE_FUNCTION", 0), ("STORE_NAME", 0)]
    ops += [("LOAD_NAME", 0), ("CALL_FUNCTION", 0), ("RETURN_VALUE", None)]
    facts = _facts((3, 4), ops, [Raw(old.dump()), "g"], ("g",), watched=bool)
    assert facts == []  # 3.0-3.5 MAKE_FUNCTION: the defaults count is not modelled
    new = Code((3, 13), assemble((3, 13), [("RETURN_CONST", 0)]), consts=[None], name="h")
    ops = [("LOAD_CONST", 0), ("MAKE_FUNCTION", None), ("STORE_NAME", 0)]
    ops += [("LOAD_NAME", 0), ("PUSH_NULL", None), ("CALL", 0), ("RETURN_VALUE", None)]
    facts = _facts((3, 13), ops, [Raw(new.dump())], ("h",), module="", watched=bool)
    assert [f["callee"] for f in facts] == ["h"]


def test_unpack_format_and_odd_shapes() -> None:
    ops = [
        *IMPORT_HASHLIB,
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("LOAD_CONST", 2),
        ("LOAD_CONST", 2),
        ("FORMAT_VALUE", 4),
        ("LOAD_CONST", 3),
        ("UNPACK_EX", 0x0101),
        ("POP_TOP", None),
        ("POP_TOP", None),
        ("POP_TOP", None),
        ("BUILD_MAP", 0),
        ("BUILD_CONST_KEY_MAP", 0),
        ("POP_TOP", None),
        ("CALL_FUNCTION", 1),
        ("POP_TOP", None),
        ("LOAD_NAME", 0),
        ("LOAD_NAME", 0),
        ("CALL_METHOD", 0),  # two non-NULL entries, neither a method: unknown callable
        ("POP_TOP", None),
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("CALL_FUNCTION", 0),
        ("CALL_FUNCTION", 0),  # calling a call's result
        ("RETURN_VALUE", None),
    ]
    facts = _facts((3, 8), ops, [0, None, "a", (1, 2, 3)], ("hashlib", "new"), watched=bool)
    assert [f["callee"] for f in facts] == ["hashlib.new", "hashlib.new", "hashlib.new()"]
    assert facts[0]["args"] == [[]]


def test_bad_keyword_names_and_counts() -> None:
    ops = [
        *IMPORT_HASHLIB,
        ("LOAD_NAME", 0),
        ("LOAD_ATTR", 1),
        ("LOAD_CONST", 2),
        ("CALL_FUNCTION_KW", 0),  # one keyword name, no argument
        ("RETURN_VALUE", None),
    ]
    assert _facts((3, 9), ops, [0, None, ("a",)], ("hashlib", "new")) == []
    ops[-2] = ("CALL_FUNCTION_KW", 1)
    with pytest.raises(PythonFormatError, match="keyword names"):
        _facts(
            (3, 9),
            [*ops[:-3], ("LOAD_CONST", 0), ("CALL_FUNCTION_KW", 0)],
            [0, None],
            ("hashlib", "new"),
        )


def test_attribute_stores_need_a_known_owner() -> None:
    src = "import ssl\nssl.x = 1\nobj = object()\nobj.y = 2\nssl.SSLContext().z = 3\n"
    facts = _host_facts(src, "m")
    assert [(f["callee"], f["args"]) for f in facts if f.get("kind") == "store"] == [
        ("ssl.x=", [[{"int": 1}]]),
        ("ssl.SSLContext.z=", [[{"int": 3}]]),
    ]
    assert _host_facts(src, "m", watched=lambda name: False) == []


def test_star_import_and_import_from_unknown() -> None:
    src = (
        "from Crypto.Cipher import *\nAES.new(b'k')\n"
        "import hashlib\nhashlib.new('a').update(b'x')\n"
    )
    facts = _by_callee(_host_facts(src, "m"))
    assert set(facts) == {"hashlib.new", "hashlib.new.update"}
    assert _by_callee(_host_facts(src, "m", watched=lambda n: n.startswith("AES"))) != {}


def test_313_superinstructions_and_null_after_global() -> None:
    body: Ops = [
        ("RESUME", 0),
        ("LOAD_CONST", 1),
        ("LOAD_CONST", 2),
        ("STORE_FAST_STORE_FAST", 0x01),  # a = b"xy", b = "sha256"
        ("LOAD_GLOBAL", 0),
        ("LOAD_ATTR", (1 << 1) | 1),  # method load: hashlib.new, self
        ("LOAD_FAST_LOAD_FAST", 0x10),  # b, a
        ("CALL", 2),
        ("POP_TOP", None),
        ("LOAD_CONST", 3),
        ("STORE_FAST_LOAD_FAST", 0x21),  # c = 7, push b
        ("POP_TOP", None),
        ("LOAD_GLOBAL", (2 << 1) | 1),  # md5, then NULL (3.13)
        ("LOAD_FAST", 2),
        ("CALL", 1),
        ("POP_TOP", None),
        ("LOAD_GLOBAL", 0),
        ("LOAD_GLOBAL", 0),
        ("LOAD_GLOBAL", 0),
        ("LOAD_SUPER_ATTR", 1),
        ("POP_TOP", None),
        ("POP_TOP", None),
        ("LOAD_CONST", 1),
        ("LOAD_CONST", 1),
        ("BUILD_STRING", 2),
        ("BUILD_LIST", 0),
        ("SWAP", 2),
        ("LIST_APPEND", 1),
        ("SWAP", 9),  # deeper than the stack: dropped
        ("LOAD_CONST", 1),
        ("RAISE_VARARGS", 1),
    ]
    func = Code(
        (3, 13),
        assemble((3, 13), body),
        consts=[None, "sha256", b"xy", 7],
        names=("hashlib", "new", "md5"),
        varnames=("a", "b", "c"),
        name="f",
        flags=0x3,
        linetable=b"\x00",  # broken: lines are left out, the facts are not
    )
    ops: Ops = [*IMPORT_HASHLIB, ("LOAD_CONST", 2), ("MAKE_FUNCTION", None), ("STORE_NAME", 1)]
    ops += [("RETURN_CONST", 1)]
    facts = _facts((3, 13), ops, [0, None, Raw(func.dump())], ("hashlib", "f"), watched=bool)
    assert [(f["callee"], f["args"], f["line"]) for f in facts] == [
        ("hashlib.new", [[{"str": "sha256"}], [{"len": 2}]], None),
        ("md5", [[{"int": 7}]], None),
    ]


def test_39_nesting_names_imports_and_branches() -> None:
    inner = Code(
        (3, 9),
        assemble((3, 9), [("LOAD_GLOBAL", 0), ("CALL_FUNCTION", 0)]),
        names=("len",),
        name="g",
        flags=0x3,
    )
    outer = Code(
        (3, 9),
        assemble((3, 9), [("LOAD_CONST", 0)]),
        consts=[Raw(inner.dump())],
        name="f",
        flags=0x3,
    )
    method = Code(
        (3, 9),
        assemble((3, 9), [("LOAD_GLOBAL", 0), ("CALL_FUNCTION", 0)]),
        names=("len",),
        name="m",
        flags=0x3,
    )
    klass = Code(
        (3, 9),
        assemble(
            (3, 9),
            [
                ("LOAD_CONST", 0),
                ("STORE_NAME", 0),
                ("LOAD_CONST", 0),
                ("STORE_NAME", 0),
                ("LOAD_NAME", 0),
                ("CALL_FUNCTION", 0),
            ],
        ),
        consts=[Raw(method.dump())],
        names=("twice",),
        name="C",
    )
    shared = Raw(bytes([outer.dump()[0] | 0x80]) + outer.dump()[1:])
    ops: Ops = [
        ("LOAD_CONST", 0),
        ("LOAD_CONST", 5),
        ("IMPORT_NAME", 0),
        ("IMPORT_STAR", None),  # from hashlib import *
        ("LOAD_CONST", 0),
        ("LOAD_NAME", 1),
        ("IMPORT_NAME", 0),  # fromlist not a constant: unknown module
        ("STORE_NAME", 2),
        ("LOAD_CONST", 0),
        ("STORE_NAME", 2),
        ("LOAD_CONST", 0),
        ("STORE_GLOBAL", 2),  # rebound
        ("LOAD_CONST", 4),
        ("LOAD_CONST", 4),
        ("BINARY_ADD", None),
        ("POP_TOP", None),
        ("LOAD_CONST", 4),
        ("LOAD_CONST", 4),
        ("MAKE_FUNCTION", 0),  # no code object among the operands
        ("POP_TOP", None),
        ("LOAD_NAME", 1),
        ("POP_JUMP_IF_FALSE", 46),
        ("LOAD_CONST", 4),  # fall-through is one deeper than the jump
        ("LOAD_NAME", 3),  # offset 46: merged stack dropped
        ("CALL_FUNCTION", 0),
        ("POP_TOP", None),
        ("LOAD_NAME", 1),
        ("JUMP_IF_NOT_EXC_MATCH", 58),  # not modelled
        ("LOAD_NAME", 3),
        ("CALL_FUNCTION", 0),
        ("RETURN_VALUE", None),
    ]
    consts: list[object] = [0, Raw(klass.dump()), shared, Raw(b"r" + struct_ref(0)), "s", ("*",)]
    facts = _facts((3, 9), ops, consts, ("hashlib", "flag", "x", "go"), watched=bool)
    callers = sorted({str(f["caller"]) for f in facts})
    assert callers == ["m:<module>", "m:C.m", "m:f.<locals>.g"]
    assert [f["callee"] for f in facts if f["caller"] == "m:<module>"] == ["go"]


def struct_ref(index: int) -> bytes:
    return index.to_bytes(4, "little")
