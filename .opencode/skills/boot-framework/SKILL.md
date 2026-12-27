---
name: boot-framework
description: Use when testing dexfile-cli against tests/boot-framework.vdex (19 MB Android-12 boot vdex with an embedded cdex) — covers wrapped magic scanning, the API ladder landing on 28, verbatim quickened odex instructions, and cdex conversion limits.
---

# boot-framework.vdex — embedded cdex with quickened odex

## What the file is

Local copy: `tests/boot-framework.vdex` (originally
`~/jadx-emu/protected_apks/test_dex/boot-framework.vdex`), 19 MB. All paths below are
repo-root-relative; run the commands from the repo root. The magic scan finds a `CDEX001`
payload at offset `0x30` (`detected: wrapped@30`), so this is an older vdex that still
embeds its dex — unlike current ART v27+ containers, which hold no dex at all.

## Verified facts (re-checked 2026-12-09 on the 0.6.0 build, vendored dev 5f12c35: the info, deep-read and convert numbers re-run)

`info` (shallow) reports:

```
version CDEX001  compact true  container false  target_api 34  detected wrapped@30
classes 6293  methods 65492  fields 48485  strings 82991  types 8067  map_items 18
```

`info --classes` (deep read) and `convert --to 037` both land on the **api 28**
interpretation instead:

```
target_api 28   (info --classes, deep read)
classes 6293    (convert --to 037)
odex_instructions 154424
```

Why the ladder matters: real-ART cdex packs legacy hidden-API bits into field flags,
which only decrypt under the api-28 interpretation. The shallow `info` read wins on
api 34 first; any command that touches all classes (`info --classes`, `convert`,
`patch`, `split`, `validate`, `outline`) re-reads deeply and falls through to 28.
Pin with `--api 28` if you want that interpretation explicitly.

## Verification anchors

- Class count **6293** — stable across shallow read, deep read and convert.
- `odex_instructions` **154424** on `convert --to 037`. This is the key regression
  number: quickened opcodes must be written verbatim, not dropped or rejected.
- `detected: wrapped@30` confirms the magic-scan path rather than a header read.
- The output `037` dex should re-read with the same class count (README's round-trip
  check), though quickened references will be unresolved to analysis tools.

Do **not** use the README's "13,754 classes / ~330k odex instructions" as an anchor
for this file — that figure describes the larger multi-part boot vdex used for the
original verification, not this 19 MB single-part artifact. (2026-12-03: the README
now anchors on this local file's verified numbers and marks the larger corpus's
figures as not verifiable here.)

## Gotchas

1. `patch` on a cdex input rewrites to **DEX037**, not 035 (cdex records only a
   one-bit source-version flag — see the cdex note in `Commands.patch`, which
   picks `DEX037` as the target). `version_to` in the JSON
   tells you what actually happened.
2. `convert --to cdex001` and `merge --allow-cdex` produce a standalone artifact for
   analysis only — it is not `PathClassLoader`-loadable on-device.
3. `validate` cannot analyze quickened odex instructions; expect `analysis_failed`
   diagnostics naming that limitation. Findings are diagnostics, not an ART verdict.
4. Newest ART (v27+, Android 13+) vdex carries no embedded dex and honestly reports
   "no readable dex magic found" — this file is old enough to work, but do not
   assume a different vdex will.
5. `info --scan` walks every instruction body and reports `odex_instructions: 154424`
   with no ambiguous bytes (CDEX001 claimants are separated by dex version, not
   options). `--era art` is the cleaner pin than `--api 28`: it locks the runtime
   family on read and write while the api ladder still picks the level.
6. `validate` lists this cdex under `header.not_checked` and `map.not_checked`: a cdex checksum also covers data
   shared with other dexes. `coverage` and `repair` refuse the wrapper.
7. For genuine dalvik-era odex (`INVOKE_DIRECT_EMPTY`), see the
   [android-legacy skill](../android-legacy/SKILL.md) instead.

## Pair with

The [dexfile skill](../dexfile/SKILL.md) — `io.md` for wrapped/magic-scan reads,
`io-options.md` for `art`/`odex` option semantics, and `opcodes.md` for the quickened
opcode family.
