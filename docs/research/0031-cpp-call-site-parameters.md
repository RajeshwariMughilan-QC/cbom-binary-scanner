# 0031 — C++ call-site parameters: Botan, Qt, Boost.Asio, liboqs-cpp (Crypto++ and Tink scoped)

**Written:** 2026-11-12. **Status:** done 2026-11-12 (results in section 9; decisions in section 8).
**For:** the optional `--ghidra` pass (`params/`), after NSS (0030): what a native C++ program's
calls into C++ crypto libraries choose. Inventory facts only.

## Why

C++ programs reach crypto through C++ libraries whose API is classes, factories taking algorithm
*names*, enums and templates: `Botan::Cipher_Mode::create("AES-256/GCM", Cipher_Dir::Encryption)`,
`QCryptographicHash::hash(data, QCryptographicHash::Sha256)`,
`boost::asio::ssl::context(ssl::context::tlsv13_client)`. Today the static scan names the
library and the algorithms it contains; the calls' choices are not read.

## 1. Sources (the user's KB, commit `cd86e31`, `knowledge_base/Cpp/`)

| Library | KB decision points | Licence | How it reaches a binary |
|---|--:|---|---|
| **Botan 3** (`botan_crypto_api_spec.csv`, `botan_constants.csv`, `botan_tls_policy.csv`, headers) | 65 | BSD-2-Clause | shared `libbotan-3.so.N`, calls imported under mangled names |
| **Crypto++** (`cryptopp_*`) | 212 | Boost Software License 1.0 (the library; some files public domain) | mostly **class templates instantiated in the program** (`GCM<AES>::Encryption`): defined, not imported |
| **Qt 6** (`qt_*`, Qt 6.8.0 function list) | 38 | **LGPL-3.0 / GPL** (or commercial) | shared `libQt6Core.so.6` / `libQt6Network.so.6`, enum arguments |
| **Tink C++** (`tink_crypto_api_spec.csv`) | 101 | Apache-2.0 | key-template factories; usually built from source into the program (Bazel), often static |
| **Boost.Asio SSL** (`boost_asio_*`) | 3 | Boost Software License 1.0 | **header-only**: wraps OpenSSL, whose calls the OpenSSL rules (0020) already read |
| **liboqs-cpp** (`liboqs_cpp_crypto_api_spec.csv`) | 2 | MIT | header-only wrapper over liboqs: the liboqs rules (0025) already read the C calls it makes |

## 2. Prior art

No tool reads C++ crypto parameters from binaries. Source-level: sonar-cryptography has no C++;
CodeQL's `experimental/quantum` covers OpenSSL (C); the KB itself is source-level (Joern).

## 3. What the binary contains (measured 2026-11-12, Botan 3.6.1, x86-64 gcc -O2)

A probe program, run through the scanner's own Ghidra pass:

| Source | Fact today |
|---|---|
| `Botan::Cipher_Mode::create("AES-256/GCM", Cipher_Dir::Encryption)` | callee `create`; args `[] [int 11] [str "AES-256/GCM"] [0] [0] [data ""]` |
| `Botan::HashFunction::create_or_throw("SHA-384")` | callee `create_or_throw`; args `[] [7] [str "SHA-384"] ...` |
| `Botan::RSA_PrivateKey(rng, 3072)` | callee `RSA_PrivateKey`; args `[] [] [3072] [65537]` |

1. **The class is lost.** The fact's callee is `Function.getName()`: `create` is
   Cipher_Mode's, HashFunction's, MessageAuthenticationCode's, PBKDF's ... -- a rule on `create`
   would be wrong. The import's mangled name (`_ZN5Botan11Cipher_Mode6createE...`) holds the
   class and the parameter types.
2. **Arguments are machine words, not C++ parameters.** A by-value class return adds a hidden
   result pointer first (x86-64: `rdi`; **aarch64: `x8`, not an argument register**, so the
   shift differs by architecture), a member or constructor adds `this`, and a
   `std::string_view` is two words (length, then pointer: the length 11 and the text above). The
   word layout follows from the declared types -- Go's case in 0019 (`go_arguments`), here from
   the Itanium C++ ABI.
3. **Imported vs. compiled in.** Botan and Qt are shared libraries: their calls are imports, as
   for C. Crypto++, Tink and the two header-only wrappers put the library's code into the
   program -- Crypto++'s `AES` / `GCM<AES>` are template instantiations whose "calls" are often
   inlined; that is the stripped-static question the user put out of v1.

## 4. Design

- **Engine (additive):** `CryptoFacts.java` adds the callee's qualified name (`Botan::Cipher_Mode::
  create`, from the demangled symbol / namespace) as `qname` beside `callee`; `c_api.normalise`
  matches rules on `qname` when present. A new `cpp_arguments()` (like `go_arguments`) regroups
  words into C++ parameters from a generated layout per function and architecture: hidden
  result pointer (x86-64 only), `this`, `std::string_view` / `const std::string&` (two words /
  one pointer), integers and enums one word.
- **Botan** (`scripts/generate_cpp_param_rules_botan.py`, headers of Botan 3.x releases): the
  factories `BlockCipher / StreamCipher / Cipher_Mode / AEAD_Mode / HashFunction /
  MessageAuthenticationCode / PBKDF / PasswordHashFamily / KDF ::create(_or_throw)` and
  `PK_Signer / PK_Verifier / PK_Encryptor_EME` padding strings -> the algorithm-name grammar
  Botan documents (`AES-256/GCM`, `SHA-384`, `HMAC(SHA-256)`, `EMSA4(SHA-256)` / `PSS(SHA-256)`,
  `Argon2id`, `PBKDF2(SHA-256)`); key constructors (`RSA_PrivateKey(rng, bits)`,
  `EC_Group("secp384r1")`, `ECDSA_PrivateKey(rng, group)`); TLS policy classes as the KB's
  `botan_tls_policy.csv` lists them.
- **Qt** (decision 1): `QCryptographicHash(Algorithm)` / `::hash(data, Algorithm)`,
  `QMessageAuthenticationCode(Algorithm)`, `QPasswordDigestor::deriveKeyPbkdf2(algorithm, ...,
  iterations, dkLen)`, `QSslConfiguration::setProtocol(QSsl::SslProtocol)`, `setCiphers` --
  enum numbers from Qt's headers.
- **Boost.Asio, liboqs-cpp:** no new rules; documented as covered through the C libraries they
  wrap (their KB decision points count as explained).
- **Crypto++, Tink:** identification stays with the static scan; their decision points count as
  explained ("compiled into the program") unless the study (section 5) shows imported calls in
  real binaries (Crypto++ ships `libcryptopp.so.8` on Ubuntu, where non-template classes may be
  imported) -- then a follow-up.

## 5. Measurement plan

1. API coverage per library (KB decision points).
2. Ground truth: `crypto-bench/studies/cparams` programs `p01`-`p06` (Botan factories, key
   constructors, PK padding, TLS policy; Qt hash / MAC / PBKDF2 / TLS; a run-time name; a helper)
   against Botan 3.x and Qt 6 (Ubuntu 24.04's `libqt6core6`), x86-64 -O0 / -O2 / stripped and
   aarch64 -O2 -- the aarch64 result-pointer case measured. **wrong = 0**.
3. Real programs: Ubuntu 24.04's `libbotan-2-19` / `libbotan-3` and Qt users (sample).

## 6. Expected gaps

Template / header-only libraries (Crypto++, Tink, Boost.Asio's own wrappers); virtual calls
through base-class pointers (`std::unique_ptr<HashFunction>` then `->update()`: the algorithm is
read at `create`); names built at run time.

## 7. Questions for the user

1. **Qt is LGPL-3.0 / GPL.** Earlier modules kept GPL / LGPL material out of the tree. Options:
   (a) do not vendor Qt headers -- the generator reads them from Ubuntu's `qt6-base-dev` at
   build time and the repo keeps only the derived enum numbers (facts, not copied code);
   (b) skip Qt in v1. (Recommended: a.)
2. **Scope:** Botan + Qt with the engine change now; Crypto++ and Tink as "explained / compiled
   in" (recommended) -- or also attempt Crypto++'s imported (non-template) calls in v1?
3. The engine change touches `CryptoFacts.java` (a new field only): every Ghidra cache is
   recomputed on the next run of an older corpus (the C corpus re-run is ~5 hours of machine
   time). OK to accept that cost?

## 8. Decisions (2026-11-12)

1. Qt: derive only -- no Qt header enters the tree; the generator reads Ubuntu's Qt 6 headers at
   build time and the repo keeps the derived enum numbers.
2. Scope: Botan + Qt with the engine change; Crypto++, Tink, Boost.Asio, liboqs-cpp explained
   (compiled in, or covered through the C library they wrap).
3. The `CryptoFacts.java` change is accepted after the cache cost was explained: cached facts
   are keyed by the script's digest, so each binary is re-analysed once on its next scan;
   results already measured stay valid (the change only adds a field).

## 9. Results (2026-11-12)

**Engine.** `CryptoFacts.java` adds `qname` (the qualified C++ name, an import's library
namespace dropped) and `sig` (the demangled prototype) to a call into a namespace or class, and
matches C++ API names in its caller selection; `params/cpp_abi.py` reads an import's mangled name
(`itanium_qualified`: nested names, constructors, destructors; templates and substitutions are
not followed) and regroups machine words into the declared parameters (`cpp_arguments`: `this`,
a hidden result pointer -- listed first by Ghidra on x86-64 *and* aarch64, measured -- and
`std::string_view` / `QByteArrayView` as two words). A word count that fits neither layout is not
read, except a constructor's shorter list (no result pointer; the words are an in-order prefix).

**Botan** (`scripts/generate_cpp_param_rules_botan.py`, headers of 3.0.0 / 3.4.0 / 3.6.1 /
3.10.0 / 3.14.1, vendored from each tag's archive because the directories move): 47 rules -- 30
argument rules checked against every release (each fits all five; `EC_Group::from_name` from
3.6), 17 algorithm-by-class rules. `params/botan_decode.py` parses Botan's algorithm-name grammar
(cipher-key/mode/padding, `HMAC(...)`, `PBKDF2(...)`, `PSS(...)`, curves, public-key names).
**Qt** (`scripts/generate_cpp_param_rules_qt.py`, Qt 6.4.2's headers read outside the tree):
9 rules; the repository keeps only the enum numbers (`QCryptographicHash::Algorithm`,
`QSsl::SslProtocol`, `QSsl::KeyAlgorithm`) and the package's sha256.

**1. API coverage:** Botan **65/65** KB decision points (47 rules, 18 explained: key / nonce
bytes, KDF names of KEM / key agreement, keys as data, `System_RNG` built inline); Qt **38/38**
(7 rules, 31 explained: cipher and curve objects, verification switches, handshakes; `QDtls` /
`QSslServer` declare no `setProtocol` in 6.4).

**2. Ground truth** (`p01` - `p05`; Botan 3.6.1, Qt 6.4.2; x86-64 gcc -O0 / -O2 / stripped,
aarch64 clang -O2; 20 binaries, all analysed):

| | expectations | exact | wrong | missed |
|---|--:|--:|--:|--:|
| all | 136 | **114 (84%)** | **0** | 22 |
| Qt | 28 | 28 | 0 | 0 |
| Botan, -O2 / stripped / aarch64 | 81 | 80 | 0 | 1 |
| Botan, -O0 | 27 | 6 | 0 | 21 |

Spurious values: **0**. The misses: at -O0 the compiler builds each `std::string_view` in stack
memory and passes copies; the engine does not follow a value through that stack copy (an engine
item, like Go's stack structs). The one -O2 miss is a name passed through a helper as `const
char*`: Ghidra listed only the `strlen` length word, not the pointer (the helper / signature item
deferred in 0025).

**3. Real programs:** Ubuntu 24.04 ships Botan **2** (`libbotan-2-19`), whose API takes `const
std::string&` (a pointer to a string object, not readable as a constant) -- not covered by these
Botan 3 rules; Qt users are many (sample run is a follow-up with the other real-program sets).
