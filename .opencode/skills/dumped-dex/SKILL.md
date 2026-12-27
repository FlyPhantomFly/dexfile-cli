---
name: dumped-dex
description: Use when a dex taken from memory or out of a packer does not read, will not load, or has methods without code — repair its header, measure which methods lost their code, recover the code from a second dump with dexfile-cli, and find the classes a stub loads by name. Not for a dex inside a wrapper (use extract) or for editing code (use patch).
---

# Dumped and unpacked dexes

Needs dexfile-cli 0.9.0 or later. Work on copies: every command writes a new file, and none changes its input unless `--out` names it.

## Order of work

1. `info <file>`: `shape.carrier: true` means no classes, or more than 1 MiB per class. That file is probably a shell around a payload, so look for the payload before the code.
2. `validate <file>`: `header.mismatches` names each header field that does not match the bytes. The top-level `ok` does not change for a bad header, so read `header.ok` too. `bad_map` issues (from the version after 0.9.0) do: the section map does not describe the file and ART refuses it, whatever the header says.
3. `repair <file>` writes `<name>.repaired.dex`. Read `reads_back`: `false` means the header is right now but the content is damaged or cut short.
4. `coverage <file>`: `recovery_rate` and `without_code`. It reads a dex the other commands refuse with "Implementation is null".
5. `recover <base> <restored>` takes the missing code from a second dump and writes `<name>.recovered.dex`. Repeat on its output with a third dump while `unrecovered_methods` is not empty.
6. `validate` the result, then load it on a device if it has to run.

To find what a stub loads, run `xrefs <file> --reflections`: `targets` holds the constant names passed to `Class.forName` and `loadClass`, and `unresolved` on a call says where a name that is not constant comes from.

## Reading `coverage`

| State | Meaning |
| --- | --- |
| `missing` | no code offset. ART refuses the whole dex |
| `zeroed` | no instructions, or only zeros. With zeros in place of the code, ART loads the dex and throws `VerifyError` for the class. With the instruction count set to 0 in a normal dex, ART refused the whole dex |
| `malformed` | the code offset does not name a code item |
| `present` | the code item is whole. Its instructions may still be encrypted: check with `validate` or `disassemble` |

A `recovery_rate` of `null` means that no method should have code.

## Gotchas

1. ART checks the checksum and `file_size`, and ignores the signature (tried on Android 16). A dex that loads can still have a wrong signature.
2. When a good dex is followed by other bytes, `repair` leaves the header alone and warns. Cut the file to its `file_size` if you want only the dex.
3. `repair` refuses cdex, 041 containers and wrapped dexes: run `extract` or `convert` first.
4. `repair` does not touch the section map. For `bad_map` issues, `convert --to` the same version writes the dex again with a new map, provided that the rest reads.
5. `recover` wants two flat DEX035 to DEX040 files, and pairs methods by class, name and descriptor. The dumps may have different id tables, but not renamed classes.
6. `coverage` refuses the pre-release versions 007 to 013: `convert --to 035` first.
7. `recover` writes a file even when some methods stay without code, and says so in `warning`. ART refuses such a file.

## Test material

No corpus is needed: `src/test/java/io/github/flyphantomfly/dexfilecli/D8Fixture.java` holds a small dex built by d8, and `RepairCommandTest` and `RecoverCommandTest` damage it in each of these ways. The [vlad-dex corpus](../vlad-dex/SKILL.md) has real files with every body emptied.

## Pair with

The [dex-format skill](../dex-format/SKILL.md) for the header and `class_data_item` layout, and the [dexfile skill](../dexfile/SKILL.md): `model-invariants.md` for why a concrete method without code does not read, `analysis-dataflow.md` for `value_sources`.
