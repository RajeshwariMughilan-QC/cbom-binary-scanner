"""Every scoring rule of spec section 8, proved on synthetic tool outputs with hand-computed expected counts."""
from conftest import gt, out


def lv(r):
    """((tp,fp,fn) at family, algorithm, parameters)"""
    return ((r.tp_family, r.fp_family, r.fn_family), (r.tp_algorithm, r.fp_algorithm, r.fn_algorithm), (r.tp_params, r.fp_params, r.fn_params))


def test_exact_match_all_levels(matcher):
    r = matcher.match(gt(["AES-256-GCM"]), out("aes-256-gcm"))
    assert lv(r) == ((1, 0, 0), (1, 0, 0), (1, 0, 0))
    assert r.decoy_hits == 0


def test_family_only_report_gets_family_credit_only(matcher):
    # tool says "AES": right family, no commitment on key size/mode. Level 1 hit; levels 2 and 3 miss the expected item
    # but the coarse report is not penalised as a false positive.
    r = matcher.match(gt(["AES-256-GCM"]), out("AES"))
    assert lv(r) == ((1, 0, 0), (0, 0, 1), (0, 0, 1))


def test_algorithm_without_mode_gets_algorithm_credit_not_parameter_credit(matcher):
    r = matcher.match(gt(["AES-256-GCM"]), out("AES-256"))
    assert lv(r) == ((1, 0, 0), (1, 0, 0), (0, 0, 1))


def test_wrong_key_size_is_false_positive_at_parameter_level(matcher):
    # RSA-1024 reported for RSA-2048: family and algorithm (RSA) right, parameter wrong -> FP and FN at level 3.
    r = matcher.match(gt([("RSA", "called", {"key_bits": 2048})]), out(("RSA", {"key_bits": 1024})))
    assert lv(r) == ((1, 0, 0), (1, 0, 0), (0, 1, 1))
    assert (r.param_correct, r.param_reported) == (0, 1)


def test_right_key_size_counts_in_parameter_accuracy(matcher):
    r = matcher.match(gt([("RSA", "called", {"key_bits": 2048})]), out(("RSA", {"key_bits": 2048})))
    assert lv(r)[2] == (1, 0, 0) and (r.param_correct, r.param_reported) == (1, 1)


def test_duplicates_are_one_finding(matcher):
    r = matcher.match(gt(["SHA-256"]), out("SHA-256", "sha256", "SHA256", "CALG_SHA_256"))
    assert lv(r) == ((1, 0, 0), (1, 0, 0), (1, 0, 0))


def test_decoy_hit_is_false_positive_and_counts_double(matcher):
    r = matcher.match(gt([], must_not_report=["CRC32"]), out("CRC32", "AES"))
    assert r.decoy_hits == 1 and r.decoy_penalty == 2
    assert lv(r) == ((0, 2, 0), (0, 2, 0), (0, 2, 0))       # both are false positives; CRC32 is additionally a decoy hit


def test_decoy_family_level_name_hits_specific_algorithm(matcher):
    # "AES" appears in a documentation string; any AES finding is a decoy hit.
    r = matcher.match(gt([], must_not_report=["AES"]), out("AES-128-CBC"))
    assert r.decoy_hits == 1


def test_decoy_specific_does_not_hit_other_algorithm(matcher):
    r = matcher.match(gt(["SHA-256"], must_not_report=["MD5"]), out("SHA-256", "SHA-1"))
    assert r.decoy_hits == 0
    assert lv(r) == ((1, 1, 0), (1, 1, 0), (1, 1, 0))       # SHA-1 is an ordinary false positive (family SHA-1 != SHA-2)


def test_clean_negative_scores_nothing(matcher):
    r = matcher.match(gt([], must_not_report=["MD5"]), out())
    assert lv(r) == ((0, 0, 0), (0, 0, 0), (0, 0, 0)) and r.decoy_hits == 0


def test_also_present_is_ignored_not_false_positive(matcher):
    g = gt(["AES-256-GCM"], also_present=["SHA-256", "SHA-512"])
    r = matcher.match(g, out("AES-256-GCM", "SHA-256"))
    assert lv(r) == ((1, 0, 0), (1, 0, 0), (1, 0, 0)) and r.ignored == ["SHA-256"]
    r2 = matcher.match(g, out("AES-256-GCM", "MD5"))
    assert lv(r2)[1] == (1, 1, 0)                            # MD5 is not in also_present


def test_also_present_does_not_hide_an_expected_sibling(matcher):
    # expected SHA-512, library also contains SHA-256; tool reports SHA-256 only -> ignored; SHA-512 missed
    r = matcher.match(gt(["SHA-512"], also_present=["SHA-256"]), out("SHA-256"))
    assert lv(r) == ((0, 0, 1), (0, 0, 1), (0, 0, 1)) and r.ignored == ["SHA-256"]


def test_unmapped_names_are_listed_and_not_penalised(matcher):
    r = matcher.match(gt(["AES-256-GCM"]), out("AES-256-GCM", "FooCipher-9000"))
    assert r.unmapped == ["FooCipher-9000"] and lv(r)[2] == (1, 0, 0)


def test_usage_accuracy_distinguishes_called_from_linked_only(matcher):
    g = gt([("SHA-256", "called"), ("MD5", "linked_only")])
    r = matcher.match(g, out(("SHA-256", {}, "called"), ("MD5", {}, "called")))
    assert (r.usage_total, r.usage_reported, r.usage_correct) == (2, 2, 1)
    r2 = matcher.match(g, out(("SHA-256", {}, "called"), ("MD5", {}, "linked_only")))
    assert (r2.usage_total, r2.usage_reported, r2.usage_correct) == (2, 2, 2)
    r3 = matcher.match(g, out("SHA-256", "MD5"))              # tool does not report usage at all
    assert (r3.usage_total, r3.usage_reported, r3.usage_correct) == (2, 0, 0)


def test_non_security_usage_can_be_scored_in_or_out(vocab):
    from scorer.matcher import Matcher
    g = gt([("MD5", "non_security"), "AES-256-GCM"])
    inc = Matcher(vocab, non_security="include").match(g, out("MD5", "AES-256-GCM"))
    assert lv(inc)[1] == (2, 0, 0)
    exc = Matcher(vocab, non_security="exclude").match(g, out("MD5", "AES-256-GCM"))
    assert lv(exc)[1] == (1, 0, 0) and exc.ignored == ["MD5"]
    exc2 = Matcher(vocab, non_security="exclude").match(g, out("AES-256-GCM"))
    assert lv(exc2)[1] == (1, 0, 0)


def test_no_double_credit_one_tool_finding_matches_one_expected(matcher):
    g = gt([("RSA", "called", {"key_bits": 2048}), ("RSA", "called", {"key_bits": 4096})])
    r = matcher.match(g, out(("RSA", {"key_bits": 2048})))
    assert lv(r) == ((1, 0, 0), (1, 0, 0), (1, 0, 1))
    r2 = matcher.match(g, out(("RSA", {"key_bits": 2048}), ("RSA", {"key_bits": 4096}), ("RSA", {"key_bits": 1024})))
    assert lv(r2)[2] == (2, 1, 0)


def test_bare_rsa_is_neutral_at_parameter_level(matcher):
    g = gt([("RSA", "called", {"key_bits": 2048}), ("RSA", "called", {"key_bits": 4096})])
    r = matcher.match(g, out("RSA"))
    assert lv(r) == ((1, 0, 0), (1, 0, 0), (0, 0, 2))


def test_config_disabled_algorithm_reported_as_enabled_is_decoy_hit(matcher):
    g = gt([("TLS-1.2", "config_enabled"), ("RC4", "config_disabled")])
    r = matcher.match(g, out("TLS-1.2", "RC4"))
    assert r.decoy_hits == 1 and lv(r)[0] == (1, 1, 0)
    r2 = matcher.match(g, out("TLS-1.2"))
    assert r2.decoy_hits == 0 and lv(r2)[0] == (1, 0, 0)


def test_sha224_vs_sha256_ambiguous_pair(matcher):
    r = matcher.match(gt(["SHA-256"]), out("SHA-224"))
    assert lv(r) == ((1, 0, 0), (0, 1, 1), (0, 1, 1))        # same family, different algorithm


def test_salsa_vs_chacha_are_different_families(matcher):
    r = matcher.match(gt(["ChaCha20"]), out("Salsa20"))
    assert lv(r) == ((0, 1, 1), (0, 1, 1), (0, 1, 1))


def test_library_name_and_version_accuracy(matcher):
    g = gt(["AES-256-GCM"], libraries=[{"name": "OpenSSL", "version": "3.5.0"}])
    r = matcher.match(g, out("AES-256-GCM", libs=[("openssl", "3.5.0")]))
    assert (r.lib_expected, r.lib_name_ok, r.lib_version_ok) == (1, 1, 1)
    r2 = matcher.match(g, out("AES-256-GCM", libs=[("OpenSSL", "3.0.0")]))
    assert (r2.lib_name_ok, r2.lib_version_ok) == (1, 0)
    r3 = matcher.match(g, out("AES-256-GCM"))
    assert (r3.lib_name_ok, r3.lib_version_ok) == (0, 0)


def test_weakness_accuracy(matcher):
    g = gt(["RSA"], weaknesses=[{"id": "md5-signature", "source": "x"}, {"id": "rsa-key-lt-2048", "source": "y"}])
    r = matcher.match(g, out("RSA", weak=["md5-signature", "tls-1.0-enabled"]))
    assert (r.weak_tp, r.weak_fp, r.weak_fn) == (1, 1, 1)


def test_matching_is_deterministic_and_order_independent(matcher):
    g = gt(["AES-128-CBC", "SHA-256", ("RSA", "called", {"key_bits": 2048})])
    a = matcher.match(g, out("SHA-256", "AES-128-CBC", ("RSA", {"key_bits": 2048})))
    b = matcher.match(g, out(("RSA", {"key_bits": 2048}), "AES-128-CBC", "SHA-256"))
    assert a == b


def test_protocol_findings_match_by_version(matcher):
    g = gt([("TLS-1.2", "config_enabled"), ("TLS-1.0", "config_disabled")])
    r = matcher.match(g, out("TLSv1.2"))
    assert lv(r) == ((1, 0, 0), (1, 0, 0), (1, 0, 0))


def test_component_of_a_listed_algorithm_is_neutral(matcher):
    # static program: library lists ECDSA and SHA3-256 in also_present; a tool that reports the curve and the Keccak permutation is not wrong
    g = gt(["SHA-256"], also_present=["ECDSA", "SHA3-256"])
    r = matcher.match(g, out("SHA-256", "Curve25519", "Keccak"))
    assert lv(r) == ((1, 0, 0), (1, 0, 0), (1, 0, 0)) and sorted(r.ignored) == ["Curve25519", "Keccak"]
    r2 = matcher.match(gt(["SHA-256"], also_present=["SHA3-256"]), out("SHA-256", "Curve25519"))
    assert lv(r2)[1] == (1, 1, 0)           # no EC algorithm in the listing: the curve is a false positive


def test_family_level_report_is_neutral_when_library_lists_a_member(matcher):
    g = gt(["ChaCha20"], also_present=["Camellia-128-CBC", "ML-KEM-768"])
    r = matcher.match(g, out("ChaCha20", "Camellia", "ML-KEM"))
    assert lv(r) == ((1, 0, 0), (1, 0, 0), (1, 0, 0)) and sorted(r.ignored) == ["Camellia", "ML-KEM"]
    r2 = matcher.match(g, out("ChaCha20", "ARIA"))
    assert lv(r2)[1] == (1, 1, 0)
