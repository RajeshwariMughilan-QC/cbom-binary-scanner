"""Reachability of JavaScript / PHP / Ruby call sites within one file (scripts/reach.py)."""

from __future__ import annotations

from typing import Any

from cbom_binary_scanner._internal.scripts.js_facts import js_facts
from cbom_binary_scanner._internal.scripts.php_facts import php_facts
from cbom_binary_scanner._internal.scripts.reach import script_reach
from cbom_binary_scanner._internal.scripts.ruby_facts import ruby_facts


def _states(parsed: Any) -> dict[str, str]:
    callers = {f["caller"] for f in parsed.facts}
    return {c: r.state for c, r in script_reach(parsed.graph, callers).items()}


def test_javascript_module_functions_need_a_reference() -> None:
    source = b"""const crypto = require("crypto");
function used() { crypto.createHash("sha256"); }
function dead() { crypto.createHash("md5"); }
function callback() { crypto.createHash("sha1"); }
setTimeout(callback, 1);
used();
"""
    assert _states(js_facts(source, "a.js")) == {"used": "yes", "dead": "no", "callback": "yes"}


def test_a_browser_script_s_functions_are_global() -> None:
    source = b"function api() { crypto.subtle.digest('SHA-256', d); }\n"
    assert _states(js_facts(source, "a.js")) == {"api": "yes"}


def test_eval_makes_no_path_unknown() -> None:
    source = b"""const crypto = require("crypto");
function dead() { crypto.createHash("md5"); }
eval(code);
"""
    assert _states(js_facts(source, "a.js")) == {"dead": "unknown"}


def test_php_private_methods_and_dynamic_calls() -> None:
    source = b"""<?php
class K {
    private function dead() { md5("x"); }
    private function helper() { sha1("x"); }
    public function api() { $this->helper(); }
}
"""
    assert _states(php_facts(source, "a.php")) == {"K::dead": "no", "K::helper": "yes"}
    assert _states(php_facts(source + b"$f();\n", "a.php"))["K::dead"] == "unknown"


def test_ruby_visibility_and_send() -> None:
    source = b"""class K
  def api; used; end
  private
  def used; Digest::SHA256.hexdigest("x"); end
  def dead; Digest::MD5.hexdigest("x"); end
end
"""
    assert _states(ruby_facts(source, "k.rb")) == {"K#used": "yes", "K#dead": "no"}
    assert _states(ruby_facts(source + b"K.new.send(:x)\n", "k.rb"))["K#dead"] == "unknown"
