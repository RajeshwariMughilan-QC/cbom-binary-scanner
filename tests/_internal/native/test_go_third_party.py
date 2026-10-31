"""Third-party Go crypto libraries, and the safety net for the ones no table maps."""

from __future__ import annotations

import pytest

from cbom_binary_scanner._internal.native.go_pclntab import (
    GoNames,
    GoNameSource,
    scan_go_symbols,
    unrecognized_crypto_packages,
)
from tests._internal.native.test_go_pclntab import _build_pclntab

_FILLER = ("go:buildid", "main.main", "runtime.main", "fmt.Println")


def _refs(*names: str) -> dict[str, str]:
    data = _build_pclntab(names=_FILLER + names)
    return {h.package: h.registry_ref for h in scan_go_symbols(data)}


def _names(*functions: str, packages: tuple[str, ...] = ()) -> GoNames:
    return GoNames(functions=functions, function_source=GoNameSource.PCLNTAB, packages=packages)


@pytest.mark.parametrize(
    ("name", "package", "ref"),
    [
        ("github.com/cloudflare/circl/kem/kyber/kyber768.(*PublicKey).EncryptTo",
         "github.com/cloudflare/circl/kem/kyber/kyber768", "kyber"),
        ("github.com/cloudflare/circl/sign/mldsa/mldsa65.SignTo",
         "github.com/cloudflare/circl/sign/mldsa/mldsa65", "ml-dsa"),
        ("github.com/tjfoc/gmsm/sm2.Sm2Sign", "github.com/tjfoc/gmsm/sm2", "sm2"),
        ("github.com/emmansun/gmsm/sm4.NewCipher", "github.com/emmansun/gmsm/sm4", "sm4"),
        ("github.com/ProtonMail/go-crypto/openpgp/elgamal.Encrypt",
         "github.com/ProtonMail/go-crypto/openpgp/elgamal", "elgamal"),
        ("golang.org/x/crypto/nacl/box.Seal", "golang.org/x/crypto/nacl/box", "curve25519"),
        ("golang.org/x/crypto/nacl/secretbox.Open",
         "golang.org/x/crypto/nacl/secretbox", "xsalsa20-poly1305"),
        ("filippo.io/edwards25519.(*Point).ScalarMult", "filippo.io/edwards25519", "ed25519"),
        ("filippo.io/mlkem768.Encapsulate", "filippo.io/mlkem768", "ml-kem"),
        ("github.com/tink-crypto/tink-go/v2/aead/aesgcm.(*Key).Parameters",
         "github.com/tink-crypto/tink-go/aead/aesgcm", "aes"),
        ("github.com/tink-crypto/tink-go/v2/signature/rsassapss.(*Signer).Sign",
         "github.com/tink-crypto/tink-go/signature/rsassapss", "rsa"),
    ],
)  # fmt: skip
def test_third_party_packages_map_to_their_algorithm(name: str, package: str, ref: str) -> None:
    assert _refs(name)[package] == ref


def test_a_major_version_suffix_does_not_hide_a_package() -> None:
    """`btcec/v2/ecdsa` is `btcec/ecdsa`; `secp256k1/v4` is `secp256k1`."""
    refs = _refs(
        "github.com/btcsuite/btcd/btcec/v2/ecdsa.Sign",
        "github.com/decred/dcrd/dcrec/secp256k1/v4.(*PrivateKey).PubKey",
    )
    assert refs == {
        "github.com/btcsuite/btcd/btcec/ecdsa": "secp256k1",
        "github.com/decred/dcrd/dcrec/secp256k1": "secp256k1",
    }


def test_the_standard_library_keeps_its_version_like_elements() -> None:
    """Only module paths drop `/vN`: `crypto/internal/entropy/v1.0.0` is a real package."""
    assert unrecognized_crypto_packages(_names("crypto/internal/entropy/v1.0.0.Seed")) == ()


def test_an_unmapped_crypto_library_is_reported_not_dropped() -> None:
    names = _names(
        "github.com/acme/pqsig/falcon512.Sign",
        "github.com/acme/gost-crypto/gost3410.(*PrivateKey).Sign[go.shape.int]",
        "golang.org/x/crypto/xts.NewCipher",
        "gopkg.in/square/go-jose.v2.(*JSONWebKey).Thumbprint",
    )
    assert unrecognized_crypto_packages(names) == (
        "github.com/acme/gost-crypto/gost3410",
        "github.com/acme/pqsig/falcon512",
        "golang.org/x/crypto/xts",
        "gopkg.in/square/go-jose.v2",
    )


def test_ordinary_packages_are_not_reported() -> None:
    names = _names(
        "main.main",
        "net/http.(*Server).Serve",
        "github.com/spf13/cobra.(*Command).Execute",
        "github.com/docker/go-connections/tlsconfig.Client",  # `tlsconfig` is not a crypto word
        "crypto/sha256.New",  # mapped
        "crypto/subtle.ConstantTimeCompare",  # names no algorithm on purpose
    )
    assert unrecognized_crypto_packages(names) == ()


def test_a_known_library_s_own_unmapped_packages_are_not_reported() -> None:
    """circl's `kem` interface and Kyber's shared internals come with its mapped packages."""
    names = _names(
        "github.com/cloudflare/circl/kem.Scheme.Name",
        "github.com/cloudflare/circl/pke/kyber/internal/common.(*Poly).NTT",
        "github.com/cloudflare/circl/kem/kyber/kyber768/internal.F",
        "golang.org/x/crypto/ssh/knownhosts.New",
        "github.com/tink-crypto/tink-go/v2/proto/aes_gcm_go_proto.(*AesGcmKey).Reset",
        "github.com/tink-crypto/tink-go/v2/internal/registryconfig.New",
        "github.com/ProtonMail/go-crypto/eax.NewEAX",
    )
    assert unrecognized_crypto_packages(names) == ()


def test_a_promoted_method_belongs_to_its_own_package_not_the_embedded_one() -> None:
    """`hpke.shortKEM.crypto/ecdh.Curve` is circl's `hpke`, not a package `ecdh.Curve`."""
    names = _names(
        "github.com/cloudflare/circl/hpke.(*shortKEM).crypto/ecdh.Curve",
        "github.com/acme/sigs.wrapper.crypto/ecdh.Curve",
    )
    assert unrecognized_crypto_packages(names) == ()


def test_gccgo_package_lists_are_checked_too() -> None:
    names = _names(packages=("github.com/acme/sm9lib/sm9",))
    assert unrecognized_crypto_packages(names) == ("github.com/acme/sm9lib/sm9",)


def test_a_module_owner_s_name_is_not_a_crypto_word() -> None:
    """`github.com/x448/float16` is a float library whose owner is called x448."""
    assert unrecognized_crypto_packages(_names("github.com/x448/float16.Float16.Bits")) == ()


def test_the_program_s_own_module_is_left_out() -> None:
    """`gh`'s `pkg/cmd/ssh-key` uses crypto through libraries that are reported themselves."""
    names = _names(
        "github.com/cli/cli/v2/pkg/cmd/ssh-key.NewCmdSSHKey",
        "github.com/acme/vault-crypto.Seal",
        "go:struct { *github.com/smallstep/zcrypto/x509.Certificate }.Verify",
    )
    assert unrecognized_crypto_packages(names, main_module="github.com/cli/cli/v2") == (
        "github.com/acme/vault-crypto",
    )


def test_a_known_library_s_internal_packages_are_not_reported() -> None:
    names = _names(
        "filippo.io/hpke/internal/byteorder.BEUint16", "github.com/pkg/sftp/internal/x.F"
    )
    assert unrecognized_crypto_packages(names) == ()


@pytest.mark.parametrize(
    ("name", "ref"),
    [
        ("software.sslmate.com/src/go-pkcs12/internal/rc2.New", "rc2"),
        ("github.com/jcmturner/gokrb5/v8/crypto/rfc4757.StringToKey", "rc4"),
        ("github.com/Azure/go-ntlmssp/internal/md4.New", "md4"),
        ("github.com/golang-jwt/jwt/v5.(*Parser).Parse", "jwt"),
        ("github.com/aws/aws-sdk-go-v2/internal/v4a/internal/crypto.ECDSAKey", "ecdsa"),
    ],
)  # fmt: skip
def test_legacy_and_protocol_libraries_found_on_real_programs(name: str, ref: str) -> None:
    assert ref in _refs(name).values()
