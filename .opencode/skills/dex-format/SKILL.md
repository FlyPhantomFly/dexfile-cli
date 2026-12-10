---
name: dex-format
description: Use when the question is about the DEX file format itself — header and section layout, instruction encodings, or Dalvik bytecode semantics — rather than the com.v7878.dex Java API. Mirrors the upstream dex-format documentation.
---

# DEX format reference

The authoritative format description for `.dex` files, kept as three reference
documents. Use this skill for "what does this field mean", "which sections exist in
which order", "what is the encoding of this instruction", or "what does this opcode
do". For the Java API that reads and writes these structures, use the
[dexfile skill](../dexfile/SKILL.md) instead.

| File | Covers |
| --- | --- |
| [references/dex-format.md](references/dex-format.md) | the file as a whole: header, string/type/proto/field/method pools, class definitions, code items, debug info, map list, containers |
| [references/instruction-formats.md](references/instruction-formats.md) | the 10x–5rc formats and payload shapes, operand widths and alignment |
| [references/dalvik-bytecode.md](references/dalvik-bytecode.md) | the opcode catalogue: mnemonics, formats, semantics and exceptions |

These are format references, not a tutorial. The version-specific opcode numbers and
the `(DexVersion, options)` resolution live in
[dexfile/references/opcode-numbers.md](../dexfile/references/opcode-numbers.md); the
`Opcode` constants and carriers live in
[dexfile/references/opcodes.md](../dexfile/references/opcodes.md) and
[dexfile/references/instructions.md](../dexfile/references/instructions.md).
