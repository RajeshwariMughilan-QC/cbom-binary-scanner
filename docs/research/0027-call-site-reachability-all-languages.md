# 0027 — Call-site reachability, every language: from "a call exists" to "the call is reached"

**Written:** 2026-11-10. **Status:** proposed; needs the user's approval (section 8). **For:** the
user's decision of 2026-11-10 to treat call-site parameters and reachability as one problem, in
every language, with the aggressive (`--ghidra`) mode as the normal way of running.

## 1. Where the scanner is today

- `cbom/compiler.py` upgrades a component to `usage=called` when a call site attaches to it
  (`cbom/parameters.called_from`): *a call to this crypto API appears in code that is not the
  crypto library's own*. Call sites come from the Ghidra pass (Go, C: OpenSSL, Windows,
  mbedTLS) and from the bytecode readers (JVM, Android, .NET, Python).
- Nothing checks whether the **calling function is ever reached** from the program's entry
  points. A call in a dead helper, in test classes shipped in a jar, or in a bundled package the
  application never imports (yt-dlp's bundle carries `websockets`, `secretstorage`) is `called`.
- The basis text says "Ghidra found the call" for bytecode call sites too (wording bug).
- Everything without a call site stays `linked` / `present` / `declared`, whatever the program
  does with it.

## 2. What is already measured (this repo)

- **Dossier 0018 (Go, 9 programs, execution truth):** Capstone over `pclntab` and Ghidra agree
  on 1,162 / 1,168 reached-or-not decisions. Sound only with roots = `main.main` + every package
  `init`, and edges = calls + code references + Go data layouts (itab, funcval); 0 real misses.
  Two FIPS rules (self-tests run only with `GODEBUG=fips140=on`) take correct "unused" labels
  from 24 to 51 of 99 unused packages. Open: stored closures, reflection, `//go:linkname`.
- **`crypto-bench/studies/reachability` (58 native binaries: C, C++, Rust, Go; gdb traces as
  truth):** Ghidra finds no meaningfully more reachable crypto than a Capstone pass (465 vs 471
  missed of 1,701 executed functions, 460 shared). The decisive result: **on static C, function
  reachability carries almost no information** -- to miss nothing that ran in OpenSSL 3, 84-90 %
  of all crypto functions must be marked reachable (provider tables reach nearly everything).

The consequence for the design: asking "is AES's code reachable?" is weak; asking "does a
**reached call site in the application** choose AES?" is strong -- and is exactly what the
call-site parameter work already extracts. The two problems are one.

## 3. Prior art to read before building (to be checked and cited in full in section 9)

- Call-graph soundness and recall in practice: Reif et al., *Judge* (ISSTA 2019); Sui et al.,
  *On the recall of static call graph construction in practice* (ICSE 2020) -- reflection,
  dynamic proxies, serialization as the recall killers on the JVM.
- JVM / Android: CHA and RTA (Bacon & Sweeney, OOPSLA 1996); Soot / SootUp, WALA, OPAL, Doop
  as reference implementations (not vendored: ideas only); FlowDroid's Android lifecycle model
  (components from the manifest, callbacks) for roots.
- Python: PyCG (Salis et al., ICSE 2021: high precision, recall limited by dynamic features);
  Jarvis (2023) on recall.
- .NET: CHA over CIL; the entry points a library exposes (public API) as roots.
- Native: the SoK on binary function and call-edge recovery cited in 0018; Ghidra headless.
  Licences: nothing is vendored; implementations here are our own, from the papers' ideas.

## 4. Design: one model, a graph per language

**Per call site:** `reached` (a root-to-caller path exists), `unreached` (analysis complete,
sound policy, no path), or `unknown` (the analysis could not run or the program uses features
that defeat it: reflection, `eval`, `getattr`, dynamic loading). **Per component**, from its
call sites and the rest of its evidence:

| usage | meaning | basis shown |
|---|---|---|
| `called` | a **reached** call site chooses the algorithm | one root-to-call path + the parameters read |
| `called-unreached` | call sites exist, all in code no root reaches | the cut: "no path from main / any init" |
| `linked` (unchanged) | code present, no call site | as today |

Nothing is removed from the CBOM (inventory only). `unknown` keeps today's `called` with the
reason ("reached not proven: the program uses reflection").

**Roots, per kind of artifact:**

| artifact | roots |
|---|---|
| Go executable | `main.main`, every package `init` (0018) |
| native executable (C, C++, Rust) | ELF entry / PE `AddressOfEntryPoint`, init / fini arrays, TLS callbacks, code `_start` hands to libc |
| native shared library, Go `c-shared` | every exported function (a library's API is its use) |
| JVM application | `main(String[])`, static initialisers of reached classes |
| JVM / .NET library, servlet, Spring | every public method of public types (a library), annotated entry points (`@RequestMapping` ...) |
| Android APK | manifest components (activities, services, receivers, providers) and their lifecycle callbacks |
| .NET executable | the entry method, static constructors of reached types, module initialisers |
| Python script / bundle | the entry script's module code; each module's top-level code when the module is imported from reached code; `if __name__ == "__main__"` |

**Edges, per language:** all compiled code -- Go, C, C++, Rust -- from **one engine, Ghidra**,
in the same headless pass that reads parameters (user decision 2026-11-10: one standard pathway
for every binary; 0018 measured Ghidra and Capstone reaching the same Go answer on 1,162 / 1,168
decisions, so nothing is lost; the walk costs 2-9 s on top of the auto-analysis the parameter
pass already pays; the study's `ExportGraph.java` already exports functions, references and data
pointers). On top of Ghidra's graph, 0018's Go rules as part of the shared model -- Ghidra does
not resolve them by itself: roots at every package `init`, edges through itabs and funcvals,
the two FIPS self-test cuts gated on the binary's `fips140` setting, inlined callees credited
from `pclntab`'s inline tree. No Capstone reachability path.
JVM / Android / .NET: CHA from the bytecode we already parse (every `invoke*` / `call*`, not
only crypto calls), RTA as the precision step (only instantiated types). Python: calls and
imports from the bytecode walker (`python/facts.py`) over every code object.

## 5. Measurement plan (truth first, held out)

Execution is the truth, as in 0018: a call site is "used" if it ran.

1. **Corpora with deliberate dead code**, added to the existing studies before any code is
   written: each program gets a crypto call in an unreferenced function, one behind a run-time
   flag that the run does not set (reached, not executed: must stay `called`), one in a function
   only reflection reaches (must be `unknown`), and an unused bundled dependency.
   goparams, cparams (OpenSSL, mbedTLS, Windows), pyparams, and JVM / Android / .NET programs.
2. **Truth by running them:** gdb traces (native, existing harness), Go coverage builds,
   `coverage.py` (Python), JaCoCo agent (JVM), a CLR profiler or `dotnet-coverage` (.NET).
3. **Numbers per language:** call sites executed but labelled `called-unreached` (**must be 0**:
   the one error the label may not make), unreached call sites correctly found, `unknown`
   share. Development on one half of the programs, reported on the held-out half.
4. **Real artifacts:** the four Python apps already fetched, real jars / APKs, curl / openssh:
   the share of call sites labelled `called-unreached`, every one checked by reading the path.
5. **Negative control** (from today's audit): reachability must not change any finding's
   presence; the CBOM keeps every component.

## 6. Order

R1 the model and output (`usage`, basis, `unknown`), fixing the "Ghidra found" wording;
R2 Go (Ghidra graph in the parameter pass; 0018's Go rules on top);
R3 Python (simplest graph, own corpus, real apps at hand); R4 JVM / Android / .NET (CHA, then
RTA); R5 native C / C++ / Rust via Ghidra, roots per format, shared libraries by exports.
Each stage: corpus with dead code, truth run, numbers, ruff / mypy / pytest green.

## 7. Known limits, stated up front

Reflection, `eval` / `getattr`, dynamic loading, JNI / P/Invoke callbacks, stored closures (0018
finding 4): labelled `unknown`, never `unreached`. Libraries have no single entry: their API is
the root, so most library call sites are `called`; that is the honest answer. A call reached on
an error path or behind a flag is `called`: reachable, not proven executed.

## 8. Questions for the user

1. Name of the new value: `called-unreached`, or keep `called` and add a `reached` property
   (`yes` / `no` / `unknown`) on each call site?
2. ~~Capstone for Go~~ -- decided 2026-11-10: Ghidra for all compiled code (Go included), one
   pathway. Without `--ghidra`, compiled code keeps `called` with reach `unknown`; the bytecode
   languages (JVM, Android, .NET, Python) need no Ghidra and get reachability in every mode.
3. Execution-truth tools in WSL / Windows (JaCoCo, `coverage.py`, `dotnet-coverage`, Go
   coverage builds): the install list goes to you before anything is installed.

## 9. Sources

Rules in this module come from these, not from hand-written guesses; each implementation file
cites the section it follows.

**Specifications**
- Python Language Reference: "The import system" (a module's code runs on first import),
  "Class definitions" (a class body runs when the defining code runs), "Calls"; PEP 8,
  "Public and internal interfaces" (a leading underscore marks an internal name).
- *The Java Virtual Machine Specification*, SE 21: 4.4.1 (`CONSTANT_Class`: every class a
  class file can name), 4.3.3 (method descriptors: `([Ljava/lang/String;)V`); *The Java
  Language Specification*, 12.4.1 (when a class is initialised: on first active use).
- ECMA-335, 6th edition: Partition II 23.1.15 (TypeAttributes visibility), 25.3.3 (CLI header,
  EntryPointToken); Partition III (operand types InlineMethod / InlineField / InlineType /
  InlineTok: the token-carrying opcodes).
- Android developers, "App manifest overview" (components the system instantiates; relative
  `android:name` resolved against the package).
- System V ABI (ELF gABI): `e_entry`, `.dynsym`, `PT_INTERP`, `.init_array` / `.fini_array` /
  `.preinit_array`; Microsoft "PE Format": `AddressOfEntryPoint`, export table, TLS callbacks,
  `IMAGE_FILE_DLL`, `.CRT$X*`; Apple Mach-O: `LC_MAIN`, `MH_DYLIB`, `__mod_init_func`.
- *The Go Programming Language Specification*, "Package initialization" (every package's `init`
  runs before `main.main`).
- POSIX `dlsym`, Win32 `GetProcAddress` / `LoadLibrary`, Java SE `Class.forName` /
  `Method.invoke` / `ServiceLoader`, .NET `Type.GetType` / `Activator.CreateInstance` /
  `Assembly.Load`: code reached by a name chosen at run time (the "opaque" lists).

**Literature (methods)**
- D. Bacon, P. Sweeney, "Fast static analysis of C++ virtual function calls", OOPSLA 1996:
  Class Hierarchy Analysis and Rapid Type Analysis -- the class-level model used for JVM /
  Android / .NET and the by-name method rule for Python.
- M. Reif et al., "Judge: identifying, understanding, and evaluating sources of unsoundness in
  call graphs", ISSTA 2019; L. Sui et al., "On the recall of static call graph construction in
  practice", ICSE 2020: reflection, dynamic loading and serialisation as what static graphs miss
  -- why those make a verdict `unknown`, never `no`.
- V. Salis et al., "PyCG: Practical call graph generation in Python", ICSE 2021: name-based
  resolution of unresolved receivers in Python.
- This repository: dossier 0018 (Go: roots `main.main` + every `init`, itab / funcval edges,
  Ghidra and Capstone agree on 1,162 / 1,168) and `crypto-bench/studies/reachability` (58 native
  binaries, gdb truth: function-level reachability on static C marks 84-90 % reachable; the data-
  object pointer edges -- two levels -- of its `tables2` mode).

## 10. Measured (2026-11-10)

Execution is the truth throughout; "unsound" is a call site whose code ran but was marked `no`.

| language | study | truth | call sites | unsound | proven unreached (`no`) | unknown |
|---|---|---|--:|--:|--:|--:|
| Python | `studies/pyreach` (8 programs, development) | `sys.settrace` | 23 | **0** | 3 | 2 |
| Python | `studies/pyparams` (12 programs, held out) | `sys.settrace` | 103 | **0** | 0 | 0 |
| JVM | `studies/jvmreach` (5 jars) | `-Xlog:class+init` | 14 | **0** | 3 | 2 |
| JVM | bench jars, `java17` + `obfuscated` (167 jars, held out) | `-Xlog:class+init` | 184 (all ran) | **0** | 0 | 0 |
| Android (DEX) | the same programs through `d8` | verdicts equal to the JVM's on all 5 | 14 | **0** | 3 | 2 |
| .NET | `studies/dotnetreach` (5 assemblies) | `DOTNET_JitDisasmSummary` | 12 | **0** | 3 | 2 |
| C (Ghidra) | `studies/nativereach` (4 programs + 1 shared library, gcc -O0) | gdb breakpoints on every function | 11 | **0** | 3 | 2 |
| Go (Ghidra) | `studies/nativereach` (4 programs) | `go build -cover` | 12 | **0** | 0 | 0 |

Compiled code: every executed call site reached (9 / 9); all three deliberately dead C call sites
proven unreached (3 / 3); `dlsym` makes both candidates `unknown`; Go's linker already removes dead
functions, so Go shows no `no` (methods reachable through reflection stay `yes`). Two graph bugs
were found by this measurement and fixed: functions with no edges were left out of the graph
("unknown" instead of "no"), and relocated pointers in untyped C tables carry no Ghidra
reference (an executed `gcm` was marked `no`); ReachGraph.java now reads aligned pointer values
inside each data object as the native study did.

Real Python apps (no truth): yt-dlp (Linux / Windows), borg, mitmproxy -- 0 `no`; 11 / 11 / 3 / 17
`unknown` where reached code imports by computed name (yt-dlp's networking handlers); the rest
reached.

What the rules learned while being measured (each found by a run, fixed, then re-measured): a
function *definition* is not a use (every Python function was "reached" by its own `def`); a
decorated function escapes into its decorator (3.11+ passes it in the call's self slot); Ghidra's
"external entry points" include every global symbol of an unstripped ELF executable, so the
roots come from the headers instead (`params/binary_roots.py`).
