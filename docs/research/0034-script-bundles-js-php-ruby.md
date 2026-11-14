# 0034 — Script bundles: JavaScript, PHP and Ruby inside artifacts (W8)

Status: **research dossier, for decision** (2026-11-12). Nothing is implemented yet. Part B
below lists the decisions the scope needs; the plan in part C follows from them.

## Why

JavaScript, PHP and Ruby ship as source code. For a binary scanner they matter only inside an
artifact the scanner meets: a Node single-executable app, a `pkg` / Bun / Deno binary, an
Electron `.asar`, a PHP `.phar`, a Ruby gem or packed Ruby, or plain script files in an archive
or image layer. This is the same problem dossier 0024 solved for Python: find the embedded
scripts, then read their crypto calls from source. Examples of such calls:

- `crypto.createCipheriv('aes-256-gcm', …)`
- `openssl_encrypt($d, 'AES-256-CBC', …)`
- `OpenSSL::Cipher.new('aes-256-gcm')`

The v1 scope (plan, "Scope of v1") counts these languages in full: call-site parameters and
reachability, rules from sources, execution truth, a held-out set and real apps.

## A. Research

### A1. Prior art

| Work | Language | What it is | Numbers / relevance |
|---|---|---|---|
| JScamd, Jia et al., USENIX Security 2026 ([listing](https://www.usenix.org/conference/usenixsecurity26/presentation/jia-shijie)) | JavaScript | Static taint analysis for crypto API misuse | Abstract and numbers not yet public. The closest work: misuse detection, not inventory. |
| Mitchell, *Checking cryptographic API specifications in JavaScript* (PhD, Royal Holloway; [record](https://pure.royalholloway.ac.uk/en/publications/checking-cryptographic-api-specifications-in-javascript/)) | JavaScript | Checks WebCrypto calls against the W3C specification | Specification-driven, the same principle as our "rules from the library's own definition" |
| LICMA, Wickert & Mezini (TU Darmstadt) | Python | AST plus backward analysis for crypto rules | Python only; already the model for dossier 0024 |
| CryptoGuard ([arXiv 1806.06881](https://arxiv.org/pdf/1806.06881)), CogniCrypt, the "Are we there yet" evaluation | Java | Misuse detectors with slicing / data flow | Java; the precision lessons (NDSS 2024, *Towards precise reporting*) apply |
| ESEM 2026, LIPIcs vol. 394 paper 53 ([pdf](https://drops.dagstuhl.de/storage/00lipics/lipics-vol394-esem2026/LIPIcs.ESEM.2026.53/LIPIcs.ESEM.2026.53.pdf)) | Python, Java, Go | Crypto-usage classification for PQC readiness | 14,508 GitHub repositories; **no JS/PHP/Ruby** |
| Vendor SAST rules (Datadog, Fluid Attacks, Xygeni) | PHP | Rules on `mcrypt_*` and `openssl_encrypt` IV/mode | Pattern lists, no published precision |

**Gap:** no published tool or study inventories crypto (with parameters) in JS, PHP or Ruby, and
none does it inside packaged binaries. There is no number to compare against, so ours will be
the first. The evaluation therefore needs execution truth (part C3), not a comparison.

### A2. Where the scripts are: bundle formats

| Format | How it stores scripts | Specification source | Stability |
|---|---|---|---|
| Plain files (`.js` `.mjs` `.cjs` `.ts`, `.php`, `.rb`) in an archive, image layer or directory | as files | — | — |
| Electron `.asar` | Pickle-framed size, a JSON header (`files` tree with offset / size, optional `integrity`), then the files concatenated, uncompressed | `@electron/asar` (MIT) README and source | stable since 2014 |
| Node single-executable app (Node ≥ 20) | a `NODE_SEA_BLOB` resource (PE resource / ELF note / Mach-O `NODE_SEA` segment) with the sentinel `NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2`; one CommonJS script plus assets | Node docs; `src/node_sea.cc` (MIT) | versioned blob, same sentinel in v20–v26 |
| `pkg` (vercel, archived at 5.8.1; maintained fork `@yao-pkg/pkg`) | `PAYLOAD` / `PRELUDE` placeholders patched with offsets; a `/snapshot/` virtual filesystem, sources optionally compiled to V8 bytecode | pkg / `@yao-pkg/pkg` source (MIT) | changes across versions; bytecode-only files have no source |
| `nexe` | resources appended after a sentinel | nexe source (MIT) | small user base |
| Bun `--compile` | runtime plus a module graph (`/$bunfs/root/…`) appended with a trailer | `oven-sh/bun` `src/StandaloneModuleGraph.zig` (MIT) | changes with Bun releases |
| Deno `compile` | 1.6–1.33: appended bundle; to 1.46: appended eszip plus `d3n0l4nd` trailer; ≥ 1.46: eszip in an object section | Deno source (MIT); DenoDig documents each variant | four layouts |
| PHP `.phar` | stub ending in `__HALT_COMPILER();`, a manifest, the files (each optionally zlib/bzip2), an MD5/SHA signature; also tar- and zip-based phars | PHP manual "Phar File Format"; Kaitai `phar_without_stub` spec (CC0) | stable |
| Ruby `.gem` | a tar holding `data.tar.gz` (the sources) and `metadata.gz` | RubyGems source (MIT/Ruby) | stable |
| Traveling Ruby | plain directories (a Ruby runtime plus the app) | — | plain files |
| OCRAN (OCRA fork, Windows) | an exe stub plus an appended LZMA-compressed file table, extracted to temp at launch | OCRAN source (MIT) | one active fork |
| Tebako (successor of ruby-packer) | a DwarFS image inside the executable | Tebako / DwarFS (GPL-3 / MIT parts) | reading DwarFS needs its own reader |

Minified bundles (webpack, esbuild) are common inside asar, SEA and pkg. They rename local
variables but keep property names, so `require("crypto").createCipheriv("aes-256-gcm", …)` keeps
its callee and string argument. Module aliasing (`const c = require("crypto")`) needs
import / alias resolution, the same need the Python reader met.

### A3. Parser

There is no pure-Python parser for all three languages. Pure-Python options are esprima-python
(ES2017, unmaintained), phply (PHP 5) and nothing for Ruby.

**tree-sitter** is the established choice, licences checked from the wheels' own metadata and
LICENSE files (2026-11-12):

| Wheel | Version | Licence | Windows x64 wheel |
|---|---|---|---|
| `tree-sitter` | 0.26.1 | MIT | 131 KB |
| `tree-sitter-javascript` | 0.25.0 | MIT | 63 KB |
| `tree-sitter-typescript` | 0.23.2 | MIT | 278 KB |
| `tree-sitter-php` | 0.25.1 | MIT | 211 KB |
| `tree-sitter-ruby` | 0.23.1 | MIT | 180 KB |

That is under 1 MB in all, with prebuilt abi3 wheels and no system dependency. The grammars
give a concrete syntax tree; the rules and the constant / alias resolution are ours, as for
Python.

### A4. What to read: APIs and libraries

The knowledge base's JS/PHP/Ruby specs are hand-written lists (17 JS libraries, 7 PHP, 8 Ruby,
about 1,000 rows), so as in 0033 they are an index only. Rules come from each API's own
definition:

| Language | Core API (definition read) | Libraries (sources / type definitions read) |
|---|---|---|
| JavaScript / TypeScript | Node `crypto` (`createCipheriv`, `createHash`, `createHmac`, `pbkdf2`, `scrypt`, `generateKeyPair(Sync)`, `createSign`, `sign`, `createECDH`, `hkdf`, `tls.createSecureContext` options); WebCrypto `subtle.*` | crypto-js, node-forge, jsonwebtoken, jose, bcrypt / bcryptjs, argon2, tweetnacl / libsodium-wrappers, @noble/*, elliptic, node-rsa, openpgp |
| PHP | `openssl_*`, `hash` / `hash_hmac` / `hash_pbkdf2`, `password_hash` (+ `PASSWORD_*` options), `sodium_*`, `mcrypt_*` (legacy) | phpseclib, firebase/php-jwt, defuse/php-encryption, paragonie/halite |
| Ruby | `OpenSSL::Cipher` / `Digest` / `HMAC` / `PKey` / `KDF` / `SSL::SSLContext`, `Digest::*` | bcrypt-ruby, ruby-jwt, rbnacl |

The core APIs' definitions are Node's `doc/api/crypto.md` and `lib/crypto.js`, PHP's stub files
(`ext/openssl/openssl.stub.php` and the others carry signatures and parameter names), and Ruby's
`ext/openssl` C sources and RBS signatures (`rbs` / `gem_rbs_collection`).

## B. Decisions needed

Decided 2026-11-12:
- **Formats:** stable formats plus pkg, Bun and Deno, as recommended in 1. nexe, OCRAN and
  Tebako are deferred.
- **Runtimes:** execution truth for PHP and Ruby runs in the official Docker images.

- **Parser:** tree-sitter as a core dependency. Ghidra reads machine code; these apps' crypto
  calls are script text inside the artifact, so they need a source parser, as Python needed
  `ast`. tree-sitter only builds the syntax tree: alias and constant resolution, rules and
  reachability stay ours. Its reliability is measured on the real samples, as the share of
  nodes in error regions, reported per file as a coverage gap.

1. **Bundle formats in v1.**
   - Recommended: plain files, asar, Node SEA, phar and `.gem` (stable, specified formats), plus
     pkg, Bun and Deno (each read from its own source for the versions that matter).
   - Deferred: nexe, OCRAN and Tebako (DwarFS), unless real samples demand them.
   - V8-bytecode-only `pkg` / bytenode files are reported as a coverage gap, never guessed at.
2. **The parser dependency.** tree-sitter plus four grammars (MIT, under 1 MB) as a core
   dependency, so these languages work in every install. Or as an optional extra, with a
   coverage gap when it is absent.
3. **Library breadth.** The core APIs of all three languages first, then the libraries listed
   in A4 in the order of use measured on real samples.
4. **Execution truth.** Node runs locally (v20.19). PHP and Ruby would run in the official Docker
   images (`php:8.x-cli`, `ruby:3.x`; a few hundred MB on C:, which was nearly full). Or install
   PHP / Ruby in WSL instead.

## C. Plan (after the decisions)

1. Bundle readers in `ingest/`, each with a coverage entry naming the format, version and file
   count, and a gap for unreadable parts.
2. A tree-sitter reader per language: imports / requires and aliases, string and number
   constants (concatenation, `const` / `define()` / Ruby constants), and object receivers
   (`cipher = OpenSSL::Cipher.new(...)` then `cipher.key_len = …`). Facts are in the same shape
   as the Python reader's, read by the shared engine (`params/apply.py`, `bytecode_report.py`).
3. Rules generated from the definitions in A4, vendored with licences. The decoders are reused:
   OpenSSL cipher names, `jose_alg`, hash names.
4. Execution truth: a crypto-bench generator per language whose programs log the parameters
   they really use at run time, then are bundled in each in-scope format. The score is 0 wrong
   and recall per format, plus a held-out set.
5. Real apps: Electron apps (VS Code, MIT), composer.phar / phpunit.phar, a Node SEA and a pkg
   CLI, a gem set. Numbers go in this dossier.
6. Reachability, as dossier 0027 does for Python: callers reached from the bundle's entry
   point.

## D. Milestone 1 done: JavaScript / TypeScript core, asar, Node SEA (2026-11-12)

- **Reader:** `scripts/js_facts.py` walks the tree-sitter JavaScript / TypeScript tree and
  writes facts in the Python facts' shape, read by the shared rules engine.
  - **Resolves:** `require` / `import` aliases and destructuring, the WebCrypto global and
    `crypto.webcrypto.subtle` aliases.
  - **Constants:** names assigned exactly once in a scope, string `+` (with numbers, as JS
    does), and integer `+ - * / ** <<`.
  - **Objects:** methods on objects a call made (`<maker>.<method>`). Chained calls keep apart
    by end offset.
  - **Option objects:** keyed by argument position (`2.modulusLength`, `1.hash.name`).
  - **Call results passed on are data:** a key derived by `scryptSync` and passed to
    `createCipheriv` is not folded into the cipher, unlike Python's composed objects.
- **Rules:** `scripts/generate_js_param_rules.py` produces `params/js_rules.toml` (30 rules) from
  `@types/node` 18.19.130 / 20.19.43 / 22.20.5 / 24.19.2 (`vendor/types-node`).
  - **Positions:** from the declared parameter names; they must agree across every overload and
    version. An option must be a property of an interface (or inline type) the parameter's type
    names.
  - **Meanings:** checked against the newest JSDoc or Node's own `crypto.md` / `tls.md` /
    `webcrypto.md` at v24.10.0 (`vendor/node-api-docs`, MIT). 18.x's `generateKey` JSDoc never
    states the unit; Node's doc does.
  - **WebCrypto per method family:** `length` is the AES key size in `generateKey` but AES-CTR's
    counter width in `encrypt`, so `encrypt` / `decrypt` read only the algorithm name.
  - **Decoders** (`params/js_decode.py`): Node's names go to OpenSSL, so they are spelled
    through the scanner's own OpenSSL getter rules. `crypto.constants.RSA_*` are OpenSSL's
    macros.
- **Engine and walker fixes:** script facts carry `lang`, so the Go method-receiver offset never
  applies to dotted JS names.
- **Bundles** (`ingest/script_bundles.py`):
  - **asar:** the Pickle-framed JSON header. Unpacked files and links are counted, not read.
  - **Node SEA:** found only with the fuse set to `:1`. The blob layout is read from Node's
    `src/node_sea.cc` at v20.19.5 and v22.20.0; v22 adds one header byte, so both are tried and
    a parse must validate. A V8-snapshot main script is a gap.
  - **New coverage flags:** `scriptBundle`, `scriptParseErrors`, `scriptNotRead`.
- **Execution truth:** `tests/fixtures/scripts/node/app` ran under `truth_hook.js` on Node 20.19.
  - 24 recorded calls. Every value the facts claim equals what Node received: 0 wrong, 0
    missing, over 40 literal / constant arguments checked.
  - The rules report 26 call sites with the expected algorithms and parameters.
  - The same files inside an asar report the same. `app.asar` was packed by `@electron/asar`
    3.2.17 itself (headers with `integrity` blocks): the reader returns both files byte for byte,
    an independent check of the reader.
  - The truth found two real gaps, both fixed: `"aes-" + 256 + "-gcm"`, and
    `crypto.webcrypto.subtle.digest(...)` losing its argument to the receiver offset.
- **Not yet:**
  - **A real SEA build** (~80 MB) is measured outside the repository; only the blob layout is
    unit-tested.
  - Webpack module-id resolution, reachability, `https` options, and JS libraries
    (milestone 5).

## E. Milestone 2 done: PHP core functions and `.phar` (2026-11-12)

- **Reader:** `scripts/php_facts.py` (tree-sitter-php) writes facts in the same shape.
  - **Names:** global functions by name; classes through `namespace` / `use` (`RSA::createKey`
    becomes `phpseclib3\Crypt\RSA::createKey`); `new`; methods on objects a call made.
  - **Values:** `const` / `define()` and variables assigned once; `.` and integer folding.
  - **Arguments:** keyed arrays are keyed by position (`1.private_key_bits`); PHP 8 named
    arguments are keyed by name. Interpolated strings are not literals.
- **Rules:** `scripts/generate_php_param_rules.py` produces `params/php_rules.toml` (79 rules)
  and `php_tables_generated.json`. Sources are vendored in `vendor/php-api-sources`.
  - **php-src's `*.stub.php`** at php-8.1.31 / 8.3.14 / 8.4.27 (PHP License 3.01, with notices):
    positions from the parameter names, which agree in every release. Stub defaults are implied
    only for calls that omit the argument (rules limited by arity): `openssl_pbkdf2`'s
    `digest_algo = "sha1"`, `openssl_sign`'s `OPENSSL_ALGO_SHA1`, the RSA functions'
    `OPENSSL_PKCS1_PADDING`. Defaults that come from `openssl.cnf` are never implied.
  - **Constants:** read through the stubs' `@cvalue`, the C macro each constant is
    (`OPENSSL_PKCS1_OAEP_PADDING` → `RSA_PKCS1_OAEP_PADDING`; 8.3 and 8.4 agree).
    `SODIUM_CRYPTO_*` constants go to libsodium's getter of the macro's name, so the existing
    libsodium decoders read them.
  - **Meanings:** checked against the PHP manual (doc-en commit `3e4d4fa`, CC BY 3.0). Examples:
    "The cipher method"; "base-2 logarithm of the iteration count" for bcrypt's `cost`;
    Argon2's `memory_cost` "in kibibytes".
  - **`PASSWORD_DEFAULT`:** the manual says it "Currently is an alias for PASSWORD_BCRYPT".
    The generator fails if that sentence ever disappears.
  - **`sodium_*`:** `PHP_FUNCTION(sodium_X)` in `ext/sodium/libsodium.c` must call libsodium's
    `X`. The algorithm is then that function's, from the scanner's own libsodium rules
    (51 functions).
- **phar:** read from php-src's format: stub, manifest, entries, raw-deflate / bzip2, CRC-32
  checked. A phar written by PHP's own `Phar` class (`main.php` gzip-compressed) gives the file
  back byte for byte.
- **Execution truth:** `tests/fixtures/scripts/php/app/main.php` ran in `php:8.3-cli` under
  `truth_hook.php`. That hook records each call's real arguments through `App\` namespace
  wrappers, keeping by-reference outputs.
  - 24 calls. Every literal value the facts claim equals what PHP received: 0 wrong, 0
    missing.
  - The rules report 25 sites (stub defaults, named arguments, password constants, sodium
    limits). `app.phar` reports the same 25.

## F. Milestone 3 done: Ruby `openssl` / `digest` and `.gem` (2026-11-12)

- **Reader:** `scripts/ruby_facts.py` (tree-sitter-ruby) writes facts in the same shape.
  - **Names:** constant paths (`OpenSSL::PKey::RSA.generate`); callers are `Module::Class#method`
    or `Module.method`; a method on an object a call made is `<maker>#method`.
  - **Setters:** `c.iv_len = 12` is a store `<maker>#iv_len=` of its value. The setter takes the
    algorithm of the object it sets.
  - **Values:** constants and locals assigned once; `+` and integer folding (`2**14`).
    Interpolated strings are not literals.
  - **Arguments:** keyword arguments are keyed by name; symbols stay symbols (`:TLS1_2`);
    constant names stay names (`OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING`). A digest built in
    place keeps its first argument, so `sign(OpenSSL::Digest.new("SHA256"), data)` has
    SHA-256 as its hash.
- **Rules:** `scripts/generate_ruby_param_rules.py` produces `params/ruby_rules.toml` (39 rules)
  and `ruby_tables_generated.json`. Sources are vendored in `vendor/ruby-api-sources`.
  - **The rbs signatures** at rbs v3.4.4 / v4.2.0 (BSD-2-Clause), for `openssl.rbs` and
    `digest.rbs`: positions and keyword names from the declared parameter names, which must
    agree in both releases. Their doc comments give the meanings (for example "lower bound on
    the supported SSL/TLS protocol version" for `min_version=`).
  - **ruby/openssl** at v3.3.0 / v4.0.2 (BSD-2-Clause): `lib/openssl/pkey.rb`, which defines
    the RSA padding constants (`PKCS1_OAEP_PADDING = 4`, read into the table), plus `ossl_ssl.c`
    (`:TLS1_2` is `TLS1_2_VERSION`), `ossl_kdf.c` and `ossl_cipher.c`.
  - **Digest classes:** a `Digest::<NAME>` class gets a rule only when the scanner's C rules
    have OpenSSL's `EVP_<name>` getter for it. `Digest::SHA2` (which takes a bit length) and
    `RMD160` have none, so they get no rule.
- **`.gem`:** a gem is a tar, so the existing tar/gzip extraction opens it. Its code comes from
  `data.tar.gz`.
  - `metadata.gz` is the specification RubyGems wrote. Its `name` and `version` become a
    library (`pkg:gem/<name>@<version>`, `scripts/gem_metadata.py`). Only those two lines are
    read; the YAML is never loaded as objects.
  - `metadata.gz` and `checksums.yaml.gz` are known files, so they raise no gap.
  - **Any archive:** an archive the extractor opened (`data.tar.gz`, a tarball in a tarball)
    no longer raises `unrecognizedFormat` for itself. Its members are what was read.
- **Execution truth:** `tests/fixtures/scripts/ruby/app/lib/vault.rb` ran in `ruby:3.3` under
  `truth_hook.rb`. That hook prepends modules that record each call's positional and keyword
  arguments, with the caller's line.
  - 25 calls. Every literal value the facts claim equals what Ruby received: 0 wrong, 0
    missing.
  - Two of the recorded calls are made by the library itself, on the caller's line.
    `RSA.new(3072)` calls `generate` (pkey.rb, `def new`), and `Digest::SHA512.hexdigest`
    calls `Digest.new` (digest.rbs). Their arguments are checked against the call written in
    the source.
  - The rules report 23 sites (key sizes, curve, cipher, nonce length, digests, HMAC,
    PBKDF2 / scrypt / HKDF parameters, OAEP, signature hashes, RSA-PSS, TLS 1.2–1.3, the
    cipher suite). `vault-1.0.0.gem`, built by `gem build`, reports the same 23 and names
    itself `vault 1.0.0`.
  - **Removed from the fixture:** `auth_tag_len=` on a GCM encryption raised an error under
    OpenSSL 3, so the line no longer appears.

## G. Milestone 4 (part): Bun and Deno executables (2026-11-13)

Both readers were written from each tool's source at several releases and checked on binaries
the official Docker images compiled (`oven/bun`, `denoland/deno`). The fixtures are the data
blocks cut from those binaries; `manifest.json` beside them records each build command, the
full binary's SHA-256 and the cut offsets.

- **Bun** (`bun build --compile`; `src/StandaloneModuleGraph.zig` at v1.1.0 / v1.2.0 / v1.3.0,
  its Rust port on main), `ingest/script_bundles.py` `read_bun_graph`.
  - The graph (strings and per-file records), then `Offsets`, then the trailer
    `
---- Bun! ----
`. It is appended (ELF, then a uint64 total) or held in a `.bun`
    section / `__BUN` segment. The reader does not depend on the container.
  - `Offsets` is 24 bytes to 1.2 and 32 from 1.3. A record has 3, 4 or 6 string pointers
    (32 / 36 / 52 bytes: 1.1, 1.2-1.3, 1.4). In every release `name` and `contents` come
    first, then encoding and loader bytes.
  - The trailer string is also in the runtime, so the last occurrence whose `Offsets` and
    records check out is taken. A plain `bun` runtime gives nothing, and no false gap.
  - **Checked on:** 7 binaries (1.1.0, 1.2.0, 1.3.0 and 1.4.4; Linux, plus Windows from
    1.2), 3 multi-file graphs, and 3 `--bytecode` builds (Bun keeps the source beside the
    bytecode).
  - **Bundled code:** Bun rewrites `require` to `__require = import.meta.require`, `const`
    to `var`, and (in 1.1) writes functions before the `var`s they read.
    - Before the fix, 1.1 lost 3 of the 22 call sites and 1.3 / 1.4 lost all of them.
    - The JS walker now treats `import.meta.require`, `module.require` and a name bound once
      to one of them as `require`. It also binds every name declared once in a scope before
      walking that scope.
    - After the fix, each binary gives the 24 sites of `main.js` + `store.js`.
- **Deno** (`deno compile`; `cli/standalone/binary.rs` at v1.46.3 / v2.0.0 / v2.2.0 /
  v2.9.8, eszip `src/v2.rs` at 0.75.0 / 0.79.1), `ingest/deno_compile.py`.
  - **Three layouts:**
    - to 1.45, appended, ending in `d3n0l4nd` and four big-endian offsets;
    - 1.46-2.0, the same block (eszip, metadata, npm VFS) in a `d3n0l4nd` section;
    - from 2.1 (not 2.2, as the release notes suggested), Deno's own serialization.
  - **2.1+:** the middle stores change between minor releases, so the VFS is found from its
    own lengths, which must land exactly on the closing magic. Local modules are VFS files.
    Remote (https / jsr) modules are reported as not read.
  - **Checked on:** binaries from 1.45.5, 1.46.3, 2.0.0, 2.1.4, 2.2.0 and 2.9.8.
    - The `node:crypto` app gives the source's 9 call sites from every release (2.1 stores
      the transpiled module with an inline source map; the sites are the same).
    - The WebCrypto app's sections are the test fixtures.
  - The runtime's own `d3n0l4nd` strings give nothing.
- **pkg** (vercel `pkg` 5.8.1 and `@yao-pkg/pkg` 6.25.0; `lib/producer.ts`, MIT),
  `ingest/script_bundles.py` `read_pkg`.
  - The payload (each file's stores, one after another), then the prelude: a function
    expression whose last arguments are the VFS JSON `{path: {store: [offset, length]}}`, the
    entry point, symlinks, a path dictionary and the compression.
    - Stores: 0 V8 bytecode, 1 source, 2 directory links, 3 stat.
    - Compression: 0 none, 1 GZip, 2 Brotli, 3 Zstd.
  - The payload ends where the prelude starts, so its start is the largest offset + length
    before it. Compressed builds name paths by dictionary indices.
  - **Checked on:** 6 binaries built in the `node:22` image (vercel and yao; source, GZip and
    bytecode builds; Linux and Windows).
    - Source and GZip builds give `main.js` / `store.js` back byte for byte, and the 24 call
      sites of the source.
    - The default bytecode build reports "2 files compiled to V8 bytecode only, no source" as
      a coverage gap, never a guess.
    - Brotli / Zstd payloads are reported as not read: the standard library has no decoder.
  - `npx pkg` was run inside Docker with the user's approval (2026-11-14).
    `pkg-fetch` has prebuilt bases only for some Node releases (22.x, 24.x, 26.x, 18.5); for
    the others it compiles Node from source.
- **Integration fixes found by scanning each format through `cbom-scan`:**
  - **Script text read twice.** The executable around a SEA / Bun / Deno / pkg bundle was
    read by the native string scan with the scripts inside it, so script text (`aes-192-cbc`,
    `prime256v1`) also appeared as names "the binary carries". Each reader now records the
    bundle's byte span, and the runtime is analysed from a copy with that span zeroed (same
    size and offsets).
  - **Wrong engine label.** Call-site reports for JS / PHP / Ruby said `bytecode`; they now
    say `source`.
  - **Anonymous callers.** A bundler's module wrapper (`var require_store = __commonJS(...)`)
    is now named by its variable (`require_store.seal`), not `<anonymous@6>.seal`.

## H. Milestone 5 (part): crypto libraries and reachability (2026-11-14)

- **Libraries, read from their own sources.** Each library is vendored at two releases, across
  a major version where there is one. Three generators read them:
  `scripts/generate_{js,php,ruby}_library_rules.py`.
  - **Positions** come from the declared parameter names and must agree in every release.
  - **Meanings** are checked against the JSDoc / docblock / YARD comment of the newest release.
  - **Defaults** are implied (by rules limited to calls that omit the argument) only when
    every release declares the same literal.
  - **JavaScript** (`vendor/js-library-types`, the packages' own `.d.ts` or DefinitelyTyped's;
    41 rules): jsonwebtoken (`sign` / `verify` algorithms), jose (`generateKeyPair` alg /
    `modulusLength` / `crv`, `generateSecret`, `SignJWT` / `CompactSign` headers), crypto-js
    (ciphers, hashes, HMACs; `PBKDF2` with `keySize` in 32-bit words), node-forge (RSA /
    Ed25519 key generation, `pkcs5.pbkdf2`, `cipher.createCipher`, `md.*`), bcrypt and bcryptjs
    (cost), and node-argon2 (variant, memory in KiB, time, parallelism, length).
    - crypto-js's `CipherOption` declares no `mode`, so no mode is read.
    - crypto-js's `SHA3` is Keccak with a configurable length, so it is not named.
  - **PHP** (`vendor/php-library-sources`: phpseclib 3.0.43 / 3.0.58, php-jwt 6.11.1 / 7.0.2;
    22 rules):
    - RSA / EC `createKey`, with the declared `$bits = 2048` implied;
    - an RSA key's `withPadding` (the `RSA::ENCRYPTION_*` constants mapped by their
      docblocks), `withHash` and `withMGFHash`, through the usual key chains;
    - the symmetric ciphers' mode and `setKeyLength`, and `setPassword` with `'pbkdf2'` (its
      variadic `$hash, $salt, $count, $dkLen`, matched only when the method is written out);
    - `Hash` (`'sha256'` default);
    - php-jwt `JWT::encode` / `new Key`.
  - **Ruby** (`vendor/ruby-library-sources`: ruby-jwt 2.10.3 / 3.3.0, bcrypt-ruby
    3.1.20 / 3.1.22, rbnacl 6.0.1 / 7.1.2; 12 rules):
    - `JWT.encode` (`algorithm = 'HS256'` implied);
    - bcrypt's `cost`;
    - rbnacl's `PasswordHash.scrypt` / `argon2i` / `argon2id`, read as the scanner's libsodium
      rules read `opslimit` / `memlimit`;
    - `SecretBox`, `Box` and `SigningKey`, from the aliases and comments in `rbnacl.rb`.
- **Execution truth for each language.**
  - **Node:** `node:22`, the libraries pinned by `package-lock.json`, a hook wrapping their
    exports and recording only calls whose direct caller is the fixture. 29 calls; 0 wrong,
    0 missing; 29 sites reported.
  - **PHP:** `php:8.3-cli`, `composer.lock`, and an Xdebug function trace filtered to calls
    made from the fixture (Xdebug's path filter matches the calling file). 17 calls; 0 wrong,
    0 missing; 15 sites.
  - **Ruby:** `ruby:3.3`, `Gemfile.lock` and libsodium, with prepended hooks. 10 calls;
    0 wrong, 0 missing; 10 sites.
  - **Found by the truth runs:**
    - a scrypt memory decoded with its two limits swapped (fixed to match the libsodium rule);
    - `new Hash()`'s default naming no algorithm (a default that names the algorithm is now
      the rule's algorithm);
    - "3DES" against the scanner's established `DES-EDE3`.
- **Reachability** (`scripts/reach.py`): per file, as Python's (dossier 0027).
  - **Edges:** each function / method the file defines, and the names each one's code
    mentions (a call, a method name, a callback passed on, a PHP callable string, a Ruby
    symbol), matched to definitions by name.
  - **Roots:** the file's top-level code, and anything another file can call: PHP functions
    and public methods, Ruby methods not declared `private` / `protected`, and the top-level
    functions of a JavaScript file with no module syntax.
  - **Unknown instead of no:** `eval`, a computed `require` / include, PHP `$f()` /
    `call_user_func`, and Ruby `send` / `instance_eval` / `method_missing`.
  - Every script call site now carries `yes` / `no` / `unknown` with its path, instead of
    "not analysed". A static `__DIR__ . '/vendor/autoload.php'` include is not dynamic.
  - The walkers' old `functions` map (caller to crypto APIs called) fed a `ScriptResult` field
    nothing read; it is removed.

## I. Milestone 5 (rest): bundler output, package documents, real packages (2026-11-14)

- **Bundler output.** The JS walker reads the shapes bundlers emit, each named from the
  bundler's own runtime:
  - interop wrappers (esbuild's `__toESM`, TypeScript's `__importDefault` / `__importStar`,
    Babel's `_interopRequire*`) and their `.default`;
  - `(0, import_x.f)(...)` calls;
  - esbuild's `__require` shim (the function that throws `Dynamic require of`);
  - webpack's `__webpack_require__("crypto")` (named ids);
  - webpack 5's production module table (`598: e => {e.exports = require("node:crypto")}`),
    whose factories' third parameter is its require (`a(598)`).
  - Comments between arguments (`__webpack_require__(/*! crypto */ "crypto")`) no longer shift
    positions.
  - **Checked on** real bundles of `tests/fixtures/scripts/node/app` built in `node:22`
    (esbuild 0.25.0, plain and minified; webpack 5.98.0, development and production; kept as
    fixtures). Each gives the sources' 24 call sites. Before this change the production webpack
    bundle gave none.
- **Package documents** (`dispatch/documents.py`). Licences, READMEs, changelogs, prose /
  markup / style / image files and VCS settings are known files, not `unrecognizedFormat` gaps.
  - composer.phar went from 27 gaps to 8.
  - Configs still go to the config reader. Sources in languages the scanner does not read
    (the bcrypt gem's C extension) stay gaps.
- **Extraction.** `tarfile.is_tarfile` reopens a file once per compression. A head with no
  NUL in its first 512 bytes and no compressed-stream magic cannot be a tar (its header is
  NUL-padded), so source and text members skip the check.
- **Real packages** (`cbom-scan --format internal`, this Windows host, 2026-11-14).
  Most of the time goes on per-member file opens, which this host's antivirus scans; on Linux
  they are cheap.

| Package | Seconds | Call sites (files) | Reached yes / no / unknown | Library | Algorithms |
|---|---|---|---|---|---|
| composer.phar 2.8.12 | 147 | 13 (10) | 10 / 1 / 2 | -- | MD5, RSA, SHA-1, SHA-256 |
| phpunit.phar 11.5 | 204 | 5 (3) | 5 / 0 / 0 | -- | MD5, SHA-1 |
| jwt-3.3.0.gem | 10 | 9 (5) | 9 / 0 / 0 | jwt 3.3.0 | HMAC, RSA, SHA-256 |
| net-ssh-7.3.0.gem | 13 | 23 (9) | 22 / 1 / 0 | net-ssh 7.3.0 | ChaCha20, EC, Ed25519, HMAC, RSA, SHA-1/256/384/512, TLS |
| rbnacl-7.1.2.gem | 9 | 1 (1) | 1 / 0 / 0 | rbnacl 7.1.2 | X25519-XSalsa20-Poly1305 |
| bcrypt-3.1.22.gem | 6 | 1 (1) | 1 / 0 / 0 | bcrypt 3.1.22 | bcrypt |
| openssl-3.3.0.gem | 11 | 5 (3) | 5 / 0 / 0 | openssl 3.3.0 | PBKDF2, SHA-256, TLS |
| VS Code (linux-x64 tar.gz, 409 MB) | 7257 | 261 (64) | 158 / 78 / 25 | OpenSSL (native) | 130 components: native, .NET and script findings |

- **VS Code (2026-11-14).** This scan started before the package-documents change, so its
  1635 `unrecognizedFormat` gaps include licences and READMEs.
  - 2 `truncated` records: extraction limits were reached.
  - 92 files with `scriptParseErrors`: minified or newer syntax the grammar marks in error
    regions.
  - Most of the 2 hours went on per-file opens on this host.
  - Re-measuring it on Linux, after the documents change, is a follow-up.
