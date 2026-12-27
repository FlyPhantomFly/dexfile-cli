---
name: milestone-dex
description: Use when testing dexfile-cli against the pre-release milestone dex corpus at tests/milestone-dex (dex007, dex009 M2/M3, dex012, dex013 plus dey wrappers) — reading, same-version round-trips, conversion to modern, and patching (written as DEX035).
---

# Milestone dex corpus — dex007 to dex013

## What the files are

Local copy: `tests/milestone-dex/` (10 files, ~50 MB; originally the `dex/` directory of
the upstream DexFile working tree). All paths below are repo-root-relative; run commands
from the repo root.

| File | Format | Classes | `detected` |
| --- | --- | ---: | --- |
| `m1@dex007@core.jar@classes.dex` | DEX007 (M1) | 702 | flat |
| `m1@dey002dex007@core.jar@classes.dey` | DEX007 in a dey wrapper | 702 | wrapped@24 |
| `m2@dex009@core.jar@classes.dex` | DEX009 (M2) | 2,259 | flat |
| `m2@dey005dex009@core.jar@classes.dey` | DEX009 in a dey wrapper | 2,259 | wrapped@28 |
| `m3@dex009@core.jar@classes.dex` | DEX009 (M3) | 3,001 | flat |
| `m3@dey006dex009@core.jar@classes.dey` | DEX009 in a dey wrapper | 3,001 | wrapped@28 |
| `m4@dex012@core.jar@classes.dex` | DEX012 (M4) | 3,007 | flat |
| `m4@dey012dex012@core.jar@classes.dey` | DEX012 in a dey wrapper | 3,007 | wrapped@28 |
| `m5@dex013@core.jar@classes.dex` | DEX013 (M5) | 3,008 | flat |
| `m5@dey013dex013@core.jar@classes.dey` | DEX013 in a dey wrapper | 3,008 | wrapped@28 |

The wrappers are found by the byte-level magic scan, so the `.dey` extension does not
matter. The flat files have no map section (`map_items: 0`).

## Verified facts (2026-12-09, dexfile-cli 0.6.0, vendored dev 5f12c35)

- **Reading:** all ten files read. The pre-vendor jar (b0a4837) could only read
  m2/m3/m5; m1 and m4 failed with `not_a_dex` because `DEX007`/`DEX012` were absent.
- **Conversion to modern:** `convert <flat> --to 035` works through `LegacyRewriter`
  (m1 → 702 classes, m4 → 3,007; m2/m3/m5 likewise). Re-reading the output reports
  DEX035 with the same class count.
- **Same-version round-trips:** `convert <flat> --to 007|009|012|013` writes the same
  version back (m1 → DEX007, 702; m4 → DEX012, 3,007; all four milestones round-trip).
- **Cross-version milestone targets are refused** (exit 2 usage): a milestone target
  only accepts the input's own version — convert to 035+ for a cross-version rewrite.
  Modern → milestone is refused for the same reason.
- **`validate` on m1:** 702 classes checked, 6,327 methods analyzed, 20
  `analysis_failed` diagnostics (legacy code patterns; treat them as diagnostics, not an
  ART verdict).
- **`split` on m1:** 702 classes, one part (well under the 64K limits).
- **`--api`:** the CLI requires `--api >= 1`; the read ladder pins the milestone API
  window automatically (dex007 = -4, dex009 = -3…-2, dex012 = -1, dex013 = 0), so no
  negative `--api` is needed.
- **`xrefs --reflections`** (2026-12-27, 0.9.0): calls found / not resolved to a constant
  are m1 26/14, m2 62/39, m3 85/56, m4 88/56, m5 88/56. The methods are rewritten to modern
  instructions for the analysis; the reported offsets are the input's.
- **`coverage`** refuses these versions (exit 2): `convert --to 035` first. `validate`
  reports the header of all five flat files as matching.
- **`info --scan`:** these files use the legacy `m-*` instruction set, not the
  odex-only set, so no `odex_instructions`/`ambiguous_*` keys appear. They are not an
  ambiguity corpus.

## Patching

Since 0.6.1, `patch` on a milestone input writes DEX035: `LegacyRewriter` turns the
legacy instructions into modern ones, which the milestone writers cannot hold, and
`version_from`/`version_to` report the change. Debug locals with no type, name or
signature no longer stop the rewrite. 0.6.0 failed here with `invalid_dex` on any
method that calls another.

## Pair with

The [android-legacy skill](../android-legacy/SKILL.md) for the framework m3/m5 corpus
and the dey odex wrappers, the [boot-framework skill](../boot-framework/SKILL.md) for
quickened odex, and the [dexfile skill](../dexfile/SKILL.md) /
[dex-format skill](../dex-format/SKILL.md) for the library and format references.
