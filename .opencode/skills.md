# Skill pack

Eight skills live under `.opencode/skills/<skill-id>/SKILL.md` — that's where OpenCode
looks for project skills. The directory name is the skill ID, `SKILL.md` is the entry
point, and `references/` and `scripts/` sit next to it. This index file stays outside
that directory so OpenCode doesn't pick it up as a flat skill. Paths are repo-root
relative unless a link says otherwise; `verify.py` sits with the dexfile skill it checks.

The Android test corpora under `tests/` are not in git — they're far too big to keep in
the repo, so each corpus skill says where its files come from.

## What's in here

Eight skills: one library API reference, one format reference, four corpus cookbooks, one workflow and one for maintaining this repo.

1. **[dexfile](skills/dexfile/SKILL.md)** — a reference skill for
   [DexFile](https://github.com/vova7878/DexFile) (v1.8.0 from Maven Central,
   pinned in `build.gradle.kts` — milestone dexes, lambda opcodes,
   version-aware `Opcode.candidates`). It maps the library's public API: 180 documented
   types (138 top-level) across 11 packages, one question per file, complete member lists.
   Entry point: `skills/dexfile/SKILL.md`.

2. **[vlad-dex](skills/vlad-dex/SKILL.md)** — cookbook for the Android platform SDK
   corpus at `tests/vlad_dex/` (15 SDK dexes, API 26–37.2, as DEX041 containers,
   **method bodies stripped**). Covers what the files contain, which commands work on
   them, the cross-API verification anchors, and the baksmali failure mode to expect.

3. **[android-legacy](skills/android-legacy/SKILL.md)** — cookbook for
   `tests/AndroidLegacy-main/` (real HTC Sooner flat DEX009/DEX013 plus two dey odex
   wrappers). Covers the legacy-opcode rewrite, dalvik-era odex counts, the wrapped
   magic scan, and why the dey files require `--to 035`.

4. **[boot-framework](skills/boot-framework/SKILL.md)** — cookbook for
   `tests/boot-framework.vdex` (19 MB Android-12 vdex with an embedded cdex). Covers the
   `wrapped@30` magic scan, the shallow-api-34 vs deep-api-28 ladder split, and the
   154,424 verbatim quickened odex instructions.

5. **[dex-format](skills/dex-format/SKILL.md)** — the DEX format itself: header and
   section layout, instruction formats, and the Dalvik bytecode catalogue. Three reference
   documents (3,550 lines) mirrored from upstream's `dex-doc-test` branch; use it when the
   question is about the format rather than the Java API.

6. **[milestone-dex](skills/milestone-dex/SKILL.md)** — cookbook for
   `tests/milestone-dex/` (dex007, dex009 M2/M3, dex012, dex013 plus dey wrappers; 702 /
   2,259 / 3,001 / 3,007 / 3,008 classes). Covers reading, same-version round-trips,
   conversion to modern, and patching (written as DEX035).

7. **[dumped-dex](skills/dumped-dex/SKILL.md)** — the workflow for a dex taken from memory
   or out of a packer: `info` shape, `validate` header report, `repair`, `coverage`,
   `recover` and `xrefs --reflections`, with what ART accepts. Needs no corpus.

8. **[dexfile-cli-count-sync](skills/dexfile-cli-count-sync/SKILL.md)** — after a subcommand is
   added, removed or renamed: checks the number stated in the README and the GitHub
   description, and the names in the latter.

## Local test corpora

Not in git — copy them from the originals when you need them:

| Path under `tests/` | Source |
| --- | --- |
| `vlad_dex/` | `~/jadx-emu/protected_apks/test_dex/vlad_dex` (15 SDK dexes, 44 MB) |
| `AndroidLegacy-main/` | `~/jadx-emu/protected_apks/test_dex/AndroidLegacy-main/` (4 dex/dey files + 550 MB of source zips) |
| `boot-framework.vdex` | `~/jadx-emu/protected_apks/test_dex/boot-framework.vdex` (19 MB) |
| `milestone-dex/` | `~/github/DexFile/dex` (10 dex/dey files, 50 MB) |

## Reference index

| File | Covers |
| --- | --- |
| `skills/dexfile/references/architecture.md` | Architecture |
| `skills/dexfile/references/io.md` | DexIO |
| `skills/dexfile/references/io-layout.md` | DexOffsets |
| `skills/dexfile/references/io-options.md` | Options |
| `skills/dexfile/references/rewriter.md` | Rewriter |
| `skills/dexfile/references/smali.md` | Smali parsing and printing |
| `skills/dexfile/references/model-types.md` | Definitions: dex, class and members |
| `skills/dexfile/references/model-ids.md` | Identifiers and descriptors |
| `skills/dexfile/references/model-bodies.md` | Method bodies and exception tables |
| `skills/dexfile/references/model-invariants.md` | Factories, duplicates and equality |
| `skills/dexfile/references/values.md` | Encoded values |
| `skills/dexfile/references/values-annotations.md` | Annotations |
| `skills/dexfile/references/values-debug.md` | Debug items |
| `skills/dexfile/references/builder-class.md` | Class, field and method builders |
| `skills/dexfile/references/code-builder.md` | Method bodies: layout, registers, blocks and handlers |
| `skills/dexfile/references/code-emitters.md` | Instruction emitters |
| `skills/dexfile/references/code-builder-enums.md` | Operand families of `CodeBuilder` |
| `skills/dexfile/references/instructions.md` | Instructions and payloads |
| `skills/dexfile/references/instruction-shapes.md` | Instruction shapes |
| `skills/dexfile/references/opcodes.md` | Opcode |
| `skills/dexfile/references/opcode-numbers.md` | Formats and opcode numbers |
| `skills/dexfile/references/constants-flags.md` | Access flags, format constants, annotation visibility |
| `skills/dexfile/references/constants-versions.md` | Versions, encoded value tags, method handles |
| `skills/dexfile/references/type-index.md` | Type index |
| `skills/dexfile/references/collections.md` | `IndexedSet`/`IndexedMap`, array-backed variants, and the sorted primitive collections |
| `skills/dexfile/references/analysis-classpath.md` | ClassPath: static resolution and dispatch |
| `skills/dexfile/references/analysis-dataflow.md` | Dataflow: analysing one method |
| `skills/dexfile/references/analysis-registers.md` | Registers: the value lattice |
| `skills/dexfile/references/analysis-types.md` | Types: TypeInfo and TypeResolver |

## dex-format references

| File | Covers |
| --- | --- |
| `skills/dex-format/references/dex-format.md` | DEX header, pools, class definitions, code items, debug info, map list |
| `skills/dex-format/references/instruction-formats.md` | the 10x–5rc formats and payload shapes |
| `skills/dex-format/references/dalvik-bytecode.md` | the opcode catalogue and semantics |

## Why keep it at all

Two of the bugs fixed in v0.1.4 (the stale `art` flag behind `withTargetApi`, and the
`header_offset`-vs-`data_offset` mix-up) were calling-convention mistakes that this pack's
`io-options.md` / `io.md` surface plainly. When working on a `*Command` class, start from the
relevant reference file instead of guessing at the API — that habit is what turned the
"unreadable" test files into working reads.

## Verified against the jar — 2026-12-09, re-run on 2026-12-21 with v1.8.0

Up to 0.6.3 the CLI's build **vendored upstream dev @ `5f12c35`** (since released as v1.8.0, which the build now takes from Maven Central; milestone dexes,
lambda opcodes, version-aware `Opcode.candidates`). The current check against the jar
built from this repo reports **2,020 of 2,020 documented signatures exact across 180
types** (0 mismatches). The verifier now also walks each type's supertypes and
interfaces, so inherited and default methods (the `IndexedMap.isEmpty`/`IndexedSet`
family) are checked where the docs list them.

The reference files were regenerated from upstream's dev branch and describe **the API
our build actually ships**: the milestone versions `DEX007`–`DEX013` (read and write),
`IndexedSet`/`IndexedMap`, the `Raw10tt`/`Raw20tt`/`Wrapper50tt` formats, 23 instruction
carriers, the six lambda opcodes, `Opcode.candidates`, the `SmaliIO.print*` family with
`SmaliOptions`, `VerificationError`, `CodeBuilder.f20bc/f40sc` and `WriteOptions`'
`class_size_hint`. Historical note: when the pin was still **DexFile v1.7.0**, 1,579 of
1,672 members verified exact across 164 types, with 20 more matching on
name+params+return with only a `final` modifier differing (all
`equals`/`hashCode`/`toString` on records — cosmetic).

The CLI's library calls all exist in the jar (it compiles against it) and are
covered by the pack — the option withers are documented once on the `DexOptions` base,
`Dex.raw` and `DexRewriter.rewriteDex` in prose sections. The check is one-directional
(doc → jar); the pack's "complete member lists" promise was not verified in reverse —
`skills/dexfile/scripts/verify.py --reverse`-style auditing shows ~622 enum constants and a
few hundred other members ride in non-signature tables, so don't treat the tables as
exhaustive.

What used to be **dev-branch-only vs the v1.7.0 pin** — and is now **part of v1.8.0**:

| Where | Items |
| --- | --- |
| `collections.md` | `replace`/`putIfAbsent`/`computeIfAbsent`/`removeRange`/`addRange`/`addAll`/`removeAtRange` on the primitive collections |
| `opcodes.md` | `Opcode.isLegacy()` |
| `analysis-dataflow.md` | `value_usages`, `is_used_in_branch`, `Position.resultType`, `Position.exceptionType`, `AnalyzedMethod.ValueUsage` |
| `code-emitters.md` | `f20bc`/`f40sc` with the `VerificationError` type |
| `smali.md` | the whole `SmaliIO.print*` family, `SmaliOptions`, `SmaliSyntaxException` — the smali printer |
| `instructions.md` | `InstructionN0ci` |

Re-run the check: `python3 .opencode/skills/dexfile/scripts/verify.py` (compares the doc
tables to `javap` of `build/libs/dexfile-cli.jar`; regenerate the jar with
`sh gradlew shadowJar` first). Re-run it whenever the DexFile pin moves.

## New instruction-family notes (from the 2026-11-23 incorporation testing)

* `assemble` now accepts **`throw-verification-error <error>, <reference>`** (and the
  jumbo 40sc form) — the smali grammar for these is new upstream. Writing them needs an
  era-matching target api: `--api 5` for the dalvik 20bc form, `--api 14` for the expanded
  40sc form (v1.7.0 could neither parse nor write these).
* `--api N` now reaches the **write** options too (assemble/patch/split/merge/convert,
  since v0.1.9+`a65e922`; `extract`'s `--api` is read-side only), not just the read ladder.
* **Known upstream ambiguity (queryable, and guarded):** opcode byte `0xed` maps to
  `throw-verification-error` (dalvik, api ≥ 5) and to `iput-char-quick` (api 23–30,
  runtime-agnostic) — reading an odex-bearing 035 file at an art-era rung can decode it
  as the quick op. On this snapshot `Opcode.candidates` filters the dex-version groups
  (`dex007+009`, `dex012+013`, `dex035+`): `candidates(0x15, DEX035)` is
  `[CONST_HIGH16]`, while `candidates(0xed, DEX035)` still exposes both claimants. It
  does not filter api/art, so the CLI keeps its own option-set sweep; the open upstream
  change `opcode-candidates-dex-version` makes the query exact per version/API window.
  The CLI refuses to write such bytes with exit 5 `ambiguous_odex`, naming the read
  interpretation, both decodings and the fix: prefer `--era dalvik|art` (pins the
  runtime family on read and write; `--api` still pins the level), then
  `--allow-ambiguous-odex` to proceed with a `warning` in the result. Non-ambiguous
  odex opcodes are written verbatim.
* **Milestone conversion:** `convert --to 007|009|012|013` writes a same-version
  round-trip; `convert` to 035+ applies `LegacyRewriter`. Cross-version milestone
  targets and modern → milestone are usage errors.
