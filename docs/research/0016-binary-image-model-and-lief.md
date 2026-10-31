# 0016 — One binary-image model, LIEF as the primary reader, our reader as the fallback

**Written:** 2026-10-23. **For:** `native/binary_image.py` (the model), `native/image_native.py`
(our reader), `native/image_lief.py` (LIEF), and every module that read ELF or PE headers itself.

## Why

**Duplication caused a real bug.** Six modules each read the ELF header and section table on
their own (`elf.py`, `placement.py`, `symbol_table.py`, `symbols.py`, `xrefs.py`,
`ar_archive.py`), and four read PE headers (`dispatch/pe_structure.py`, `placement.py`,
`functions.py`, `instruction_constants.py`). Five ELF copies read the ELF32 section-header
fields at offsets 46/48/50, where the gABI puts them; `elf.py` read them at 42
(`e_phentsize`), so every 32-bit ELF yielded no linked libraries and no imports. A second
32-bit fault sat in `xrefs.py`: `SHT_REL` relocations (i386, ARM32) were given addend 0,
though the gABI stores a REL addend in the relocated field.

**Measured comparison** (scratch harness, 2026-10-23; 629 ELF files including 280 archive
members, 130 PE; ELF scored against GNU binutils `readelf`):

| | ours | LIEF 1.0.0 | pyelftools 0.33 / pefile 2024.8.26 |
|---|---|---|---|
| intact files, sections / symbols / DT_NEEDED / imports | all equal | all equal | all equal |
| time, ELF set / PE set | 4.6 s / 0.1 s | 47 s / 0.5 s | 95 s / 5.6 s |
| 474 damaged copies: process crash or hang | 0 | 0 | 0 |
| damaged copies rejected | 0 | 23 ELF, 30 PE | 220 ELF, 26 PE |
| on the 23 ELF LIEF rejected, names ours recovered | 99.7% | — | — |
| names invented on damaged PE | 1,485 (fixed to 2) | 6 | 2 |
| ELF with its section table destroyed | nothing | reads `PT_DYNAMIC` | nothing |

That comparison only scored facts our reader already produced. Checked separately on 530 PE
files (the 130 plus 400 from `C:\Windows\System32`): **131 have delay-load imports our reader
never read**, among them `bcrypt.dll`, `crypt32.dll`, `cryptsp.dll`, `secur32.dll`,
`wintrust.dll` and `advapi32.dll`; 1,845 imports are by ordinal. And by inspection our readers
had no program-header path, no extended section numbering, no compressed sections, and no
forwarded or bound imports.

## Licences, read from the files

- **LIEF 1.0.0** — Apache-2.0, read from `LICENSE` at the `1.0.0` tag (the wheel carries
  none); vendored as `vendor/lief-licence`. Released 2026-07-12, six releases in 2026.
  Commercial use, modification and redistribution permitted with notice.
- The format specifications implemented by our reader: the System V ABI generic ELF
  specification (gABI), the Microsoft PE/COFF specification, and the psABI supplements for
  REL implicit addends. Specifications, not code; nothing copied.

## What we adopt

1. **One model.** `BinaryImage`: format, word size, byte order, machine, file kind; sections
   (in table order, the ELF null section included so indexes line up); program segments;
   both symbol tables in file order; relocations with their addends resolved; linked
   libraries; imports (library, name or ordinal, delay-loaded or not); exports (with
   forwarders); and for PE the data directories, so RVA translation lives in one place. Every
   consumer reads this; none parses headers.
2. **LIEF is the primary reader; ours is the fallback.** `read_image` tries LIEF, and when
   LIEF raises or returns nothing it reads the file with ours and says so
   (`BinaryImage.reader`, `fallback_reason`), which the scan reports as coverage. Never a
   silent second opinion: a result always says which reader produced it.
3. **Ours is fixed to the specifications, not only kept.** Program headers and `PT_DYNAMIC`
   (gABI "Dynamic Section", with `DT_HASH` from the gABI and `DT_GNU_HASH` as glibc and
   binutils define it), extended section numbering (`SHN_XINDEX`, `e_shnum == 0`),
   compressed sections (`SHF_COMPRESSED`, zlib; zstd where `zstandard` is installed), REL
   implicit addends for the word-sized relocation types of each psABI, PE delay-load
   imports (PE/COFF "Delay-Load Import Tables") and forwarded exports. (Bound imports were
   planned here and rejected; see "As built".)
4. **A differential test**: every tracked fixture, and the corpus when built, read by both
   readers; any disagreement on the model's facts fails.
5. **LIEF becomes a required dependency** (it was the `macho` extra). A scanner that silently
   reads less when one library is missing is harder to reason about than one that needs it.

## What we reject

- **Ordinal → name resolution.** No specification defines it; each DLL's export table does.
  An ordinal import is kept as `(library, ordinal)`, which still proves the DLL is linked.
- **Running LIEF in a separate process.** It did not crash on 474 damaged files, and Mach-O
  already runs it in-process. Recorded as the first thing to revisit if a crash is ever seen.
- **Silent fallback on *any* disagreement.** The fallback runs when LIEF fails or contradicts
  the file's own header (see "As built"); otherwise LIEF's result stands and the differential
  test is what checks it.

## As built (2026-10-23)

What the plan above became, and where measurement changed it.

**The readers agree.** `image_lief` and `image_native` were compared field by field over the
model (sections, segments, both symbol tables, relocations, libraries, imports, exports, data
directories) on 842 images (the comparison set and corpus archive members in place) and 519
System32 binaries plus archive members: no field differs on any of the 1,444. In a 879-DLL
System32 sample the own reader now finds delay-load imports in 429 and forwarded exports in
20. `tests/_internal/native/test_binary_image.py` keeps the agreement true on the tracked
fixtures (every member of the OpenSSL archive, the ELF shared objects, compiled
zlib/zstd-compressed objects) on any machine.

**LIEF is not taken on trust where the header says otherwise.** Plan item 2 ran the fallback
only when LIEF fails. Three measured LIEF deviations made that too narrow, so the fallback
also runs when LIEF's reading contradicts what the file declares, and the image records why:

| LIEF behaviour | Measured on | Handling |
|---|---|---|
| Byte order chosen from the architecture, not `EI_DATA` | x86-64 header declaring big-endian: every field byte-swapped | header's class/order/machine compared; mismatch -> own reader |
| Extended section numbering not implemented (`e_shnum == 0` reads as no sections) | gABI-conformant object, count in section header 0 | header declares a section table and LIEF read none -> own reader |
| Delay-load descriptor without `dlattrRva` read as RVAs | PE32 in the Visual C++ 6 layout: DLL name empty, imports lost | `LiefUnreadable` -> own reader, which subtracts the image base |
| Unnamed forwarded export given the forwarder string as its name | msIso.dll: NumberOfNames 0, two exports "named" `msiso.#215` | adapter drops them; the model holds Name Pointer Table exports |

Each fallback raises `CoverageFlag.NATIVE_READER_FALLBACK` (informational), naming the
reason; for an archive, the number of members and the first reason.

**REL implicit addends live in the model, not a reader.** LIEF reports an `Elf32_Rel` addend
as 0. Both readers leave it unset, and `binary_image` reads it from the relocated field for
the word-sized types of each psABI (i386, Arm, MIPS). On `tests/fixtures/native/libtoy_aes_i386.a`
(`gcc -m32 -O2`), the static S-box and table now resolve to `aes_encrypt_block`; before, every
section-relative reference landed on the section's first byte.

**Bound imports: rejected.** The bound import directory restates DLLs the import table
already names, with timestamps for the loader's prebinding; its forwarder references name
dependencies of dependencies, which are not this binary's inventory. Nothing is lost
without it.

**x86 PC-relative addends (fixed after this dossier, see 0017).** An `R_X86_64_PC32` addend
is the referent's offset minus the bytes from the field to the end of its instruction, so
`xrefs` read it as landing before the table. That was in how `xrefs` interprets addends, not
in either reader; 0017 records the measurement and the fix.

**Dependency.** `lief>=1.0.0` is now in `[project.dependencies]`; the `macho` extra is gone.
An install without dependencies still works: ELF and PE fall back to the own reader with the
reason "lief is not installed", and Mach-O raises `MACHO_LIB_MISSING` as before.
