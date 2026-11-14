"""The JavaScript facts walker and file detection (dossier 0034)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

from cbom_binary_scanner._internal.scripts.detect import script_language
from cbom_binary_scanner._internal.scripts.js_facts import js_facts

REPO = Path(__file__).resolve().parents[3]


def _calls(source: str, name: str = "a.js") -> list[tuple[str, list[Any], dict[str, Any]]]:
    facts: list[Any] = js_facts(source.encode(), name).facts
    return [(str(f["callee"]), f["args"], f["kwargs"]) for f in facts]


def test_imports_and_requires_name_the_module() -> None:
    calls = _calls(
        """
        import crypto from "node:crypto";
        import * as c2 from "crypto";
        import { createHash as h } from "crypto";
        const { pbkdf2Sync: p, scryptSync } = require("crypto");
        const c3 = require("crypto");
        crypto.createHash("a"); c2.createHash("b"); h("c"); p(); scryptSync(); c3.createHmac("d");
        require("crypto").createHash("e");
        """
    )
    assert [c for c, _, _ in calls] == [
        "crypto.createHash", "crypto.createHash", "crypto.createHash", "crypto.pbkdf2Sync",
        "crypto.scryptSync", "crypto.createHmac", "crypto.createHash",
    ]  # fmt: skip


def test_constants_fold_only_where_certain() -> None:
    calls = _calls(
        """
        const c = require("crypto");
        const A = "aes-" + 128 + "-cbc", BITS = 1024 * 2, SHIFT = 1 << 14;
        let changing = 1; changing = 2;
        function f(param) { c.createCipheriv(A, k, iv); c.x(BITS, SHIFT, changing, param, 3 / 2); }
        """
    )
    assert calls[0][1][0] == [{"str": "aes-128-cbc"}]
    assert calls[1][1] == [[{"int": 2048}], [{"int": 16384}], [], [], []]  # 3/2 is not exact


def test_methods_on_objects_a_call_made() -> None:
    facts = js_facts(
        b'const c = require("crypto"); const h = c.createHash("sha1"); h.update("x");'
        b' c.createHash("md5").update("y").digest("hex");',
        "a.js",
    ).facts
    by: dict[str, Any] = {str(f["callee"]): f for f in facts}
    makers: list[Any] = [f for f in facts if f["callee"] == "crypto.createHash"]
    assert by["crypto.createHash.update"]["receiver"] in ([m["site"][0]] for m in makers)
    digest = by["crypto.createHash.update.digest"]
    assert digest["receiver"] != digest["site"]  # chained calls keep apart (end offsets)


def test_option_objects_are_keyed_by_position() -> None:
    (_, args, kwargs) = _calls(
        'const c = require("crypto"); const o = { modulusLength: 4096 };'
        ' c.subtle.deriveKey({ name: "PBKDF2", hash: { name: "SHA-256" } }, k,'
        ' { name: "AES-GCM" }, o);'
    )[0]
    assert kwargs == {
        "1.name": [{"str": "PBKDF2"}],
        "1.hash.name": [{"str": "SHA-256"}],
        "3.name": [{"str": "AES-GCM"}],
        "4.modulusLength": [{"int": 4096}],
    }
    assert args[0] == [] and args[2] == []


def test_a_call_result_passed_on_is_data() -> None:
    (_, args, _) = _calls(
        'const c = require("crypto"); c.createCipheriv("x", c.scryptSync(), iv);'
    )[0]  # the outer call is recorded first
    assert args[1] == [{"call": "crypto.scryptSync"}]  # no site: never absorbed


def test_unparsed_regions_are_measured_not_guessed() -> None:
    result = js_facts(b'const c = require("crypto"); c.createHash("sha256"); }}} ((', "a.js")
    assert result.error_ratio > 0
    assert [f["callee"] for f in result.facts] == ["crypto.createHash"]


@pytest.mark.parametrize(
    ("name", "head", "expected"),
    [
        ("app.js", b"x", "javascript"), ("lib.mts", b"x", "javascript"),
        ("types.d.ts", b"x", None), ("index.php", b"<?php", "php"), ("Rakefile.rb", b"x", "ruby"),
        ("bin/cli", b"#!/usr/bin/env node\n", "javascript"), ("tool", b"#!/usr/bin/ruby\n", "ruby"),
        ("app.js", b"\x00\x01binary", None), ("README", b"text", None),
    ],
)  # fmt: skip
def test_script_language(name: str, head: bytes, expected: str | None) -> None:
    assert script_language(name, head) == expected


def _script(name: str) -> Any:
    spec = importlib.util.spec_from_file_location(f"{name}_t", REPO / "scripts" / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_generated_js_rules_are_current() -> None:
    assert _script("generate_js_param_rules").main(["--check"]) == 0


def test_bundler_require_forms_name_the_module() -> None:
    calls = _calls(
        """
        var __require = import.meta.require;
        var a = __require("crypto");
        var b = import.meta.require("node:crypto");
        var c = module.require("crypto");
        a.createHash("sha256"); b.createHash("sha384"); c.createHash("sha512");
        """
    )
    assert [(c, a) for c, a, _ in calls] == [
        ("crypto.createHash", [[{"str": "sha256"}]]),
        ("crypto.createHash", [[{"str": "sha384"}]]),
        ("crypto.createHash", [[{"str": "sha512"}]]),
    ]


def test_a_function_written_before_the_var_it_reads() -> None:
    """Bundlers hoist functions above the `var`s they read; by the time a call runs, a name
    assigned once holds its value. One assigned twice stays unknown."""
    calls = _calls(
        """
        function f() { crypto.generateKeyPairSync("rsa", { modulusLength: BITS }); g(TWICE); }
        var crypto = require("crypto");
        var BITS = 1024 * 3;
        var TWICE = 1; TWICE = 2;
        function g(x) { crypto.createHash(x); }
        """
    )
    assert calls[0] == ("crypto.generateKeyPairSync", [[{"str": "rsa"}], []],
                        {"2.modulusLength": [{"int": 3072}]})  # fmt: skip
    assert ("crypto.createHash", [[]], {}) in calls


def test_a_bundler_module_wrapper_is_named_by_its_variable() -> None:
    facts: list[Any] = js_facts(
        b"""var __require = import.meta.require;
var require_store = __commonJS((exports, module) => {
  var c = __require("crypto");
  function seal() { c.createHash("sha256"); }
});
""",
        "a.js",
    ).facts
    assert [(f["caller"], f["callee"]) for f in facts] == [
        ("require_store.seal", "crypto.createHash")
    ]
