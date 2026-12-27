---
name: vlad-dex
description: Use when working with the Android platform framework corpus at tests/vlad_dex (15 API-26…37.2 SDK dexes as DEX041 containers) — inspection, cross-API diffing, conversion, splitting or patch round-trips with dexfile-cli. Explains what the files contain, what works, what cannot work, and the verification anchors.
---

# vlad_dex corpus — what it is and how to use it

Local copy: `tests/vlad_dex/` (originally `~/jadx-emu/protected_apks/test_dex/vlad_dex`).
All paths below are repo-root-relative; run the commands from the repo root.

## What the files are

`tests/vlad_dex/android/sdk/android-{26..37}{.0,.1,.2}.dex` — one Android SDK platform framework dex per
API level from 26 to 37 (the 36/37 eras have preview splits: 36.0/36.1, 37.0/37.1/37.2).
Every file is a **DEX041 container** (even the API-26-era one — they were repackaged), each
holding 1 part except android-37.2 (2 parts: 6,613 + 11 classes; part1 is real content —
`org.xml.sax.helpers.*` etc., outlined fine).

**The concrete method bodies are stripped.** Verified by raw `code_item` inspection and a
DexFile walk of the whole android-26 part: all 44,306 methods read as `insns_size=0`,
`registers_size=255`, no debug info, no try blocks. Only interface/abstract classes (807 of
4,181 in android-26) have no code_item at all. These files are **metadata-only frameworks**:
API surface without code. Do not use them for code-level analysis — there is nothing to
decompile, and third-party tools mislead:

- baksmali/smali (dexlib2 3.0.10) hard-fails on the ~3,374 concrete classes per file whose
  empty `code_item` carries `ins_size > 0` (`InstructionOffsetMap$InvalidInstructionIndex`,
  exit 255) — it silently produces only the 807 interface/abstract classes. This is a
  dexlib2 limitation on stripped code_items, **not** a sign that dexfile-cli corrupted
  anything: the original container, our 035 extract and our 037/041 conversions all fail
  identically (same 3,374 / same 807), and DexFile itself reads all of them consistently.
- the dev-branch DexFile (which models `InstructionN0ci` / 20bc-40sc and ships the smali
  printer) reads the same empty bodies — this corpus does not exercise those formats.

## What works (info counts re-checked 2026-12-09 on the 0.6.0 build, vendored dev 5f12c35; the command table stands from the 0.5.0 re-check)

| Task | Command | Notes |
| --- | --- | --- |
| container summary | `info <file>` | returns the **container shape**: `container: true`, `parts[]` with per-part counts — no `counts`/`target_api` at top level. ~0.5–0.6 s per file |
| pull parts out | `extract <file> --out DIR` | parts are re-serialized as **DEX035** flat files (1.7–2.2 s); class counts match the container report exactly |
| class list of a part | `info <part.dex> --classes --limit N` | deep read; totals match the container report |
| per-class API surface | `outline <part.dex> --class <dotted.Name>` | fields (name/type/flags), methods (name/descriptor/flags/registers), super, interfaces, annotation count. Missing class → usage error, exit 2 |
| version conversion | `convert <file> --to 037` | containers convert **per part** (`<out>.partN.037.dex` naming); counts preserved; `odex_instructions` key appears only when > 0 (these frameworks are non-quickened → absent). 041→041 round-trip preserves part count + sums |
| 64K splitting | `split <part> --out DIR` | a 6,613-class framework part balanced to **1 part** (well under 64K refs); `total_classes` preserved |
| bodies per method | `coverage <file>` | reads the container; every concrete method is `zeroed` and `recovery_rate` is 0.0 (android-26: 37,467 of 44,306 methods; 37.2: 58,207 of 65,744). Checked 2026-12-27 on 0.9.0 |
| patch round-trip | `patch <part> --ops ops.json --out out.dex` | mechanically fine (re-read counts identical), but code-touching ops (`replace-const-string`, `replace-method-body`) **always match 0 here — there is no code** |

## Verification anchors (use for regression checks)

Monotonic class counts, stable across re-reads and round-trips:

```
android-26:4181  27:4201  28:4332  29:4530  30:4750  31:5073  32:5079  33:5280
android-34:5720  35:5981  36.0:6227  36.1:6270  37.0:6440  37.1:6458  37.2:6624 (6613+11)
```

`android.os.Build` outline across eras: field_count 24 (API 26) → 28 (API 31+) — a quick
sanity canary that conversion preserved members.

## Gotchas

0. `info` gives a container one `shape` for the whole file. A part has no size of its own to
   judge: in 37.2 the first part's `file_size` is 120 and the last one counts all the data.
1. `info` on these files never returns top-level `counts` — read `parts[].counts`.
2. `--classes` on a **container** is ignored (the container branch returns before the class
   listing) — extract first, then list the part.
3. `outline`/`split`/`patch` refuse containers by design (`run extract or convert first`,
   exit 2) — but `patch` parses its ops file **before** reading the dex, so a broken ops
   file surfaces as rc=1 `unexpected` before the container guard can fire.
4. `replace-const-string` and `replace-method-body` are useless on this corpus (no bodies).
   Use it for surface-level patch tests: `rename`, `flip-flags`, `retarget-invoke` (these
   touch model metadata, which exists).
5. For code-level testing use the other corpora: the
   [boot-framework skill](../boot-framework/SKILL.md) (`tests/boot-framework.vdex`,
   Android-12, quickened odex, 154,424 odex instructions written verbatim on convert) and
   the [android-legacy skill](../android-legacy/SKILL.md)
   (`tests/AndroidLegacy-main/dex/*`, real HTC Sooner M3/M5 dexes with legacy + dey odex).

## Pair with

The [dexfile skill](../dexfile/SKILL.md) for the library API behind these commands;
`io-options.md` there explains the `art`/`odex` option semantics that decided the read
ladder behavior on the other corpora. The two corpus skills linked above cover the
code-bearing dexes this metadata-only set cannot exercise.
