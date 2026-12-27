---
name: android-legacy
description: Use when testing dexfile-cli against the AndroidLegacy-main corpus (real HTC Sooner framework dex009/dex013 plus dey odex wrappers) — covers legacy instruction rewriting, dalvik-era odex, wrapped magic scanning, and the correct --to target for each file.
---

# AndroidLegacy corpus — legacy dex and dey odex

## What the files are

Local copy: `tests/AndroidLegacy-main/` (originally
`~/jadx-emu/protected_apks/test_dex/AndroidLegacy-main/`). All paths below are
repo-root-relative; run the commands from the repo root. The only files dexfile-cli reads
are in `tests/AndroidLegacy-main/dex/`:

| File | Format | What it exercises |
| --- | --- | --- |
| `dex009@framework.jar@classes.dex` | flat DEX009 (pre-release M3) | legacy `m`-prefixed opcode set, no map section |
| `dex013@framework.jar@classes.dex` | flat DEX013 (pre-release M5) | same, later milestone |
| `dey006dex009@framework.jar@classes.odex` | DEX009 inside a dey/odex wrapper | wrapped magic scan + dalvik-era odex opcodes |
| `dey013dex013@framework.jar@classes.odex` | DEX013 inside a dey/odex wrapper | same, later milestone |

The `img/` and `sdk/` directories (ROM dumps and old SDK zips, ~550 MB total) are the
source material these dexes came from. dexfile-cli does not read them; leave them alone.

## Verified facts (re-checked 2026-12-09 on the 0.6.0 build, vendored dev 5f12c35: the four info counts and the convert rows re-run)

From `info` on the four files:

```
dex009 flat:  version DEX009  target_api -2  detected flat       classes 2412  methods 23181  fields 13981  strings 40906  types 2817  map_items 0
dex013 flat:  version DEX013  target_api  0  detected flat       classes 2910  methods 27883  fields 17080  strings 46553  types 3386  map_items 0
dey006 odex:  version DEX009  target_api -2  detected wrapped@28  classes 2412  (same ids as the flat dex009)
dey013 odex:  version DEX013  target_api  0  detected wrapped@28  classes 2910  (same ids as the flat dex013)
```

`target_api -2` / `0` are the pre-release milestone eras, not errors: the read ladder
tries the version's API window (`-3..-2` for DEX009, `0` for DEX013) and pins the
first interpretation that reads, rather than climbing to 34.

From `convert`:

```
dex009 flat --to 037      -> classes 2412, no odex_instructions key
dex013 flat --to 037      -> classes 2910, no odex_instructions key
dey006 odex --to 035      -> classes 2412, odex_instructions 82959
dey013 odex --to 035      -> classes 2910, odex_instructions 98498
dey006 odex --to 037      -> exit 4 invalid_dex, "cannot write opcode INVOKE_DIRECT_EMPTY into the chosen target"
```

The two flat dexes pass through `LegacyRewriter` automatically before any write
(`toModernIfNeeded` in `DexInput.java`), which is what makes a DEX037 output
possible at all. `--era dalvik` is the cleaner pin for all four files: it locks the
runtime family on read and write instead of guessing an api level, and `info --scan`
reports the odex counts (82,959 / 98,498 for the dey pair) with no ambiguity — DEX009/013
bytes are separated by dex version, not options.

## Verification anchors

- Class counts are the stable surface: **2412** for the 009/dey006 pair, **2910** for
  the 013/dey013 pair. They must survive convert to 035/037 unchanged.
- The dey odex wrappers carry real dalvik-era odex opcodes, including
  `INVOKE_DIRECT_EMPTY`, which is only encodable at api <= 13. A `--to 037` on those
  files should fail honestly with the opcode named (exit 4); `--to 035` is the correct
  target. Do not "fix" that refusal.
- `odex_instructions` should appear only for the two dey files, with the counts above.

## Gotchas

1. `--to 037` on a dey odex is *supposed* to fail. It is an era constraint, not a
   parser bug.
2. The wrapper is found by the byte-level magic scan (`detected: wrapped@28`), not by
   a header at offset 0. A reader without that scan reports "no readable dex magic".
3. `map_items: 0` on all four files is expected for these pre-release formats.
4. The corpus is a framework, so `validate` will report many `references_unknown`
   for hierarchy links that leave the dex. That is by design.
5. `validate` reports a checksum and signature mismatch in `header` for the two dey files
   and none for the flat ones. The top-level `ok` does not depend on it.
6. Written odex opcodes are verbatim: analysis tools may not resolve quickened
   references. For code-level odex testing also see the
   [boot-framework skill](../boot-framework/SKILL.md); for the pre-release milestone
   cores (dex007/012 and M2/M4) see the
   [milestone-dex skill](../milestone-dex/SKILL.md).

## Pair with

The [dexfile skill](../dexfile/SKILL.md) — `rewriter.md` for `LegacyRewriter`,
`io-options.md` for the `art`/`odex` option semantics, and `constants-versions.md`
for why 009/013 are pinned to their own era.
