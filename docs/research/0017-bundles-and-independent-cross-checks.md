# 0017 — .NET single-file bundles, and independent cross-checks for the .NET and Go readers

Status: built 2026-10-23. Follows 0016 (one binary-image model, LIEF primary). Three gaps
were named: .NET single-file bundles ("AsmResolver or dnfile"), a cross-check for the Go
readers ("GoReSym"), and x86-64 relocation references resolving before their table.

## 1. .NET single-file bundles

### What was missed

`dotnet publish -p:PublishSingleFile=true` appends the application's assemblies, native
libraries and configuration to a copy of the apphost, then writes a manifest. The scanner saw
a native executable. Measured on a program that hashes with SHA-256, encrypts with AES-256 and
signs with RSA-3072/PSS (`tests/fixtures/managed/dotnet_bundle/src`):

| Bundle | Before | After |
|---|---|---|
| .NET 8, framework-dependent, win-x64 / linux-x64 | nothing | AES, RSA, SHA256 from `CryptoBundle.dll` |
| .NET 5 (manifest 2.0), .NET Core 3.1 (1.0) | nothing | the same |
| .NET 8, self-contained, compressed, 171 files | 5 algorithms (apphost bytes) | 44, each placed in its assembly |

### The standard

There is no specification document. The format is what dotnet/runtime writes and its host
reads, MIT-licensed, pinned at v8.0.8 in `vendor/dotnet-runtime-bundle`:

- `HostModel/Bundle/{Bundler,Manifest,FileEntry,FileType}.cs` and `HostModel/AppHost/HostWriter.cs`
  (the writer).
- `corehost/bundle/{header,file_entry}.{h,cpp}` and `corehost/apphost/bundle_marker.cpp`
  (the host's reader, and the placeholder compiled into every apphost).

Layout:

- **Placeholder.** An int64 manifest offset, then 32 bytes: the SHA-256 of ".net core bundle".
- **Header.** The manifest version (1.0, 2.0 or 6.0), the file count and the bundle ID. From
  version 2 it also holds the deps.json and runtimeconfig.json locations and flags.
- **Entries.** Offset, size, compressed size (version 6 and later; raw DEFLATE when nonzero),
  type, then path.

`FileEntry.cs`'s comment puts the type first. Its `Write` method and the host's `read` put it
after the sizes, and the reader follows the code. (`bundle_marker.cpp`'s comment says "64
bytes" for the 32-byte signature.)

### Libraries considered

| | Licence (read from LICENSE) | Bundles | Decision |
|---|---|---|---|
| AsmResolver | MIT (Washi) | yes (`AsmResolver.DotNet.Bundles`) | rejected: C#. A Python scanner would have to ship and run a .NET runtime to use it. |
| dnfile 0.18.0 | MIT (MalwareFrank) | no: not one reference in its source | adopted as the **test oracle** for the metadata reader (section 2), not for bundles |
| dotnet/runtime sources | MIT (.NET Foundation) | defines the format | implemented from them: `ingest/dotnet_bundle.py` |

### Built

- `read_bundle` finds the first signature, which is the apphost's own; the bundled files all
  follow it. Every field is checked the way the host checks it, and every file must lie
  between the apphost and the manifest. The SDK's `Microsoft.NET.HostModel.dll` carries the
  signature as a constant at offset 26,792, and it is rejected.
- `extract.py` lists the apphost (its bytes before the first bundled file) under the bundle's
  own containment chain, then each file as a child. Every extractor now routes members
  through `_member_and_contents`, where that entry stands in for the whole file. Otherwise a
  bundle inside an archive would be analysed twice: once whole, with every embedded library
  attributed to the apphost, and once in parts.
- Coverage: `dotnetSingleFileBundle` gives the manifest version, the file count and how many
  files are compressed. A file that does not inflate to its declared size raises
  `EXTRACT_ERROR`.
- Measured: all six real bundles read (versions 1.0, 2.0 and 6.0; PE and ELF apphosts). All
  169 compressed files of the self-contained build inflate to exactly their declared size.

### Still open

- **Presence and usage.** A self-contained bundle carries the whole framework, so its
  inventory lists everything `System.Security.Cryptography.dll` implements: DES, RC2, DSA,
  every curve. The application calls four of them. The inventory is true to the file, but it
  cannot say which algorithms the program uses.
- **Code-signing algorithms.** Every Microsoft assembly carries an Authenticode signature,
  and its RSA-SHA384 and RSA-SHA1 OIDs are reported. That was true before bundles for any
  signed DLL in an archive.

## 2. dnfile as the metadata reader's cross-check

`managed/dotnet_metadata.py` was compared with dnfile 0.18.0, table by table, over the .NET
8.0.8 shared framework and the .NET Framework 4 assemblies of a Windows 11 install:

| | Assemblies | Rows | Differing |
|---|---|---|---|
| TypeRef, TypeDef, MethodDef, MemberRef | 402 managed (57 native DLLs rejected by both) | 815,971 | 0 |

dnfile is in the `dev` extra. `tests/_internal/managed/test_dotnet_metadata_dnfile.py` holds
the agreement on the tracked assemblies, including one read out of a bundle, and skips when
dnfile is absent.

## 3. GoReSym as the Go readers' cross-check

GoReSym v3.4.1 (Mandiant, MIT, `vendor/goresym-licence`) was built from source and run as a
separate program. `scripts/goresym_crosscheck.py` compares its JSON with `go_pclntab` and
`go_buildinfo`. Over 35 binaries (Go 1.15–1.26 toolchain releases; one program for 386,
amd64, arm, arm64, mips, mipsle, ppc64, riscv64 and s390x; and the pre-1.18 fixtures):

- **Functions.** No function GoReSym recovered is missing from ours. Ours is a superset by
  1,070–3,638 names. Since Go 1.16, `funcnametab` also names every function inlined into
  another, and GoReSym lists only `functab`. The proof is that with inlining off
  (`-gcflags=all=-N -l`), and on Go 1.15, the two sets are equal. An inlined crypto routine's
  code is in the binary, so the superset is the right inventory.
- **Toolchain version, main module, dependencies.** Equal on every binary.
- **GoReSym cannot read Go 1.27** ("no valid pclntab found"). Ours reads both 1.27.3 fixtures.

The comparison found two defects in ours, both fixed:

1. **Names were decoded as ASCII.** The compiler writes `·` (U+00B7) into closure and
   wrapper names (`(*Conn).Close·dwrap·1`). With ASCII decoding and replacement, 14–396
   names per binary did not come out as the name in the binary. They are now decoded as
   UTF-8, and the same fix applies to the `ar` symbol index.
2. **Pre-1.18 buildinfo returned nothing.** That buildinfo stores the addresses of two Go
   string headers. This was out of scope while no reader mapped addresses. Since 0016, the
   image model maps them through ELF PT_LOAD segments and PE sections, as Go's
   `debug/buildinfo` does. Go 1.15–1.17 binaries now report their toolchain version and
   modules. The fixtures are Go 1.15.15 for big-endian 32-bit ELF and 64-bit PE; four more
   targets were checked against `go version -m`. Mach-O stays a reported gap, because the
   model does not read it.

## 4. x86 PC-relative relocation references

`xrefs` took an `R_X86_64_PC32` addend as the referent's offset. The CPU adds the
displacement to the next instruction, so the psABI addend is the offset minus the bytes from
the field to the end of the instruction: 4 for a `lea`, more when an immediate follows.

Measured over four x86-64 corpus archives (OpenSSL gcc and clang, mbedTLS, wolfSSL), the
results on the 13,515 references that have a referent:

| Outcome | References |
|---|---|
| Correct | 733 |
| Resolved to nothing | 7,586 |
| Resolved to the table laid out before the right one | 5,196 |

An example of the last row: ARIA's `S1` users were filed under `S2`.

Now the instruction holding the field is decoded with Capstone and its end is added back.
Without Capstone, such a reference stays unresolved rather than guessed. Data-section fields
and the other ABIs carry exact offsets.

Independent check: the (table, function) pairs were rebuilt from GNU objdump 2.42 `-dr`, using
binutils' own instruction boundaries and relocation parsing. They agree with `xrefs` on
105,005 pairs. 135 more differ only in which alias names the function (`ENGINE_by_id` vs
`ENGINE_by_id.localalias`, `.cold` splits). The regression test is SM4's four back-to-back
T-tables in the tracked OpenSSL archive.
