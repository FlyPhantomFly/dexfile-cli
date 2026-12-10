Up: [SKILL.md](../SKILL.md)

# Formats and opcode numbers

`Format` is the width and operand shape of an encoding; `Opcodes` turns an `Opcode` into the
integer a dex file stores. Neither is a number table: the number depends on `DexVersion` and on the
options, so it is resolved per configuration and never stored next to a constant.

## com.v7878.dex.Format

`public enum Format`

Invariant: a format is a fixed width of 1..5 code units, or a payload whose `getUnitCount()` is -1;
`hasReferenceType1()` is true for the 16 formats with a reference slot and `hasReferenceType2()`
only for `Format45cc` and `Format4rcc`.

**Fields** — `public static final Format`: 1 unit - `Format10t` `Format10x` `Format11n` `Format11p` `Format11x` `Format12x` `FormatRaw10x` `FormatRaw10c` `FormatRaw10tt`

**Fields** — `public static final Format`: 2 units - `Format20bc` `Format20t` `Format20t_24` `Format21c` `Format21ih` `Format21lh` `Format21s` `Format21t` `Format22b` `Format22c` `Format22s` `Format22t` `Format22x` `Format23x` `Format25x` `FormatRaw20c` `FormatRaw20tt` `FormatWrapper20x`

**Fields** — `public static final Format`: 3 units - `Format30t` `Format31c` `Format31i` `Format31t` `Format32x` `Format34c` `Format35c` `Format3rc`

**Fields** — `public static final Format`: 4 units - `Format40sc` `Format41c` `Format45cc` `Format4rcc` `FormatWrapper40ci`

**Fields** — `public static final Format`: 5 units - `Format51l` `Format52c` `Format5rc` `FormatWrapper50tt`

**Fields** — `public static final Format`: payload, -1 units - `ArrayPayload` `PackedSwitchPayload` `SparseSwitchPayload` `MPackedSwitchPayload` `MSparseSwitchPayload`

`Format.ArrayPayload` and the class `com.v7878.dex.immutable.bytecode.ArrayPayload` share a name:
qualify the constant when both are imported. `Format20bc` and `Format40sc` are the odex
verification-failure pair - `throw-verification-error` (`0xed`, Dalvik and odex only, API 5+) and
its `/jumbo` form (stored as the first unit `0xffff`, expanded API 14-15 plus odex) - and share the
`InstructionN0ci` carrier.

**Methods**

| Signature | Note |
|---|---|
| `public static Format[] values()` | declaration order |
| `public static Format valueOf(java.lang.String name)` | IllegalArgumentException when absent |
| `public int getUnitCount()` | 1..5, or -1 for a payload |
| `public boolean isPayload()` | the five payload constants |
| `public boolean hasReferenceType1()` | one reference slot |
| `public boolean hasReferenceType2()` | `Format45cc`, `Format4rcc` |

`isPayload()` never coexists with a reference: a payload carries data, not references. The two
slots of `Format45cc`/`Format4rcc` are a method and a proto, and `Format` says nothing about which
pool a slot points into - that is the opcode's `getReferenceType1()`.

## com.v7878.dex.Opcodes

`public final class Opcodes`

Invariant: one immutable table per `(DexVersion, options)` pair; a constant whose constraint rejects
the configuration is simply absent, so a miss is a normal outcome.

**Methods**

| Signature | Note |
|---|---|
| `public static Opcodes of(DexVersion dex, DexOptions<?> options)` | reads api, art, odex, expanded and the lambda flag |
| `public Opcode getOpcodeByValue(int value)` | IllegalArgumentException when nothing matches |
| `public int getOpcodeValue(Opcode opcode)` | IllegalArgumentException when the constraint rejects |

Both directions agree: `getOpcodeByValue(getOpcodeValue(op)) == op` for every opcode the
configuration allows.

## The constraint model

An `Opcode` constant carries a **constraint**, not a number: a predicate over the dex version, the
api level, the runtime and the `odex`/`expanded`/lambda flags, plus the integer it maps to.
`Opcodes.of` walks every constant, keeps the ones the constraint accepts and stores value ->
constant. A miss throws `IllegalArgumentException` naming the opcode, its constraint and the
options configuration.

`getOpcodeByValue` also lists constants whose constraint *contains* the requested number, which is
how you learn that a value exists in another configuration.

Four independent inputs, in order of effect:

| Input | Effect |
|---|---|
| dex version | modern needs dex035+ or any compact dex; legacy needs a milestone version exactly |
| api | polymorphic/custom calls at 26, method-handle/type constants at 28, lambda at 24-25, /jumbo at 14-15 |
| art | a few odex quick-field and quick-invoke numbers differ between Dalvik and ART |
| odex, expanded, lambda | odex-only, expanded and lambda constants are absent unless their own flag is on |

`odex` and `EXPANDED` are **independent**: a /jumbo constant that is also odex-only needs both
flags, and turning `odex` on enables no /jumbo constant. `odexOnly()` means
`withOdexInstructions(true)`, not "inside an .odex container". `isExpanded()` means
`withExpandedInstructions(true)` with api 14-15, whatever the dex version. `isExperimentalLambda()`
means `withLambdaInstructions(true)` with api 24-25: the six lambda constants answer `0xf3` and
`0xf5`-`0xf9` there, and `0xf4` belongs to nothing.

`0x15` is `CONST_WIDE_16` in the milestone versions and `CONST_HIGH16` from dex035 on; `0x1a` is
`M_CONST_SPECIAL` against `CONST_STRING`; `THROW` is `0x32`, `0x33` or `0x27`; `ARRAY_PAYLOAD`
(`0x300`) keeps one number everywhere.

Two shapes that are easy to misread. `11p` is legacy-only and holds the two
`m-const*` instructions, which are **not** odex (`odexOnly()` is false for both). And `sget`/`sput`
with all their typed forms are `21c` - one register plus a field index - so they need
`InstructionN1c`, never a `22c` carrier. `34c` is legacy-only, and the `RAW*` constants have no
number at all: their first code unit is the stored value. The `WRAPPER_*` constants take
`0xf900`-`0xff00`, which is how a raw instruction survives a byte round trip
(instructions.md).

Read a number through the table, never from a constant:

```java
Opcodes table = Opcodes.of(DexVersion.DEX038, ReadOptions.defaultOptions());
int value = table.getOpcodeValue(Opcode.INVOKE_VIRTUAL);   // 0x6e
Opcode back = table.getOpcodeByValue(0x6e);                // Opcode.INVOKE_VIRTUAL
```

## Ambiguous odex opcode bytes (across option sets)

**Within one option set a byte has exactly one claimant.** Ambiguity is *across option
sets*: the same byte decodes as different instructions depending on the reader's
api / art-vs-dalvik era, and the file carries no runtime-era info. Generated from the same
sweep the CLI uses (`Commands.buildAmbiguity`: per dex version, api `min..min(max, 37)` ×
art × odex=true × expanded × lambda, values 0x00–0xFF via `Opcodes.getOpcodeByValue`),
verified against upstream `Opcode.java` constraints.

| dex version | ambiguous bytes (odex=true) |
| --- | --- |
| DEX035 | **28** with the lambda era swept (22 without it): 0x73, 0xe3–0xeb, 0xed–0xf2 (0xf0 has 3 claimants), 0xf3, 0xf5–0xf9 (lambda claimants at api 24–25; 0xf4 carries no instruction), 0xfa–0xff |
| DEX036 | 8: 0xe3–0xea |
| DEX037/038/039/040/041/CDEX001/DEX007/DEX009/DEX012/DEX013 | none — verified: even with the lambda era swept (withLambdaInstructions at api 24–25), the lambda opcodes only appear in DEX035's table |
| DEX035 with odex=**false** | 1: 0xff (`CONST_CLASS_JUMBO` vs `CONST_METHOD_TYPE`) |

DEX035 claimant detail (constraint summary from `Opcode.java`):

| byte | claimant A | claimant B | (C) |
| --- | --- | --- | --- |
| 0x73 | RETURN_VOID_BARRIER (dalvik, api ≥ 11) | RETURN_VOID_NO_BARRIER (odex, api 23–30) | |
| 0xe3–0xeb | iget/iput-quick family (odex, dalvik-era encodings) | sget/sput/iget/iput-volatile (odex, art-era) | |
| 0xed | IPUT_CHAR_QUICK (odex, api 23–30) | THROW_VERIFICATION_ERROR (odex, dalvik, api ≥ 5) | |
| 0xee | EXECUTE_INLINE (odex, dalvik) | IPUT_SHORT_QUICK (odex, api 23–30) | |
| 0xef | EXECUTE_INLINE_RANGE (odex, dalvik) | IGET_BOOLEAN_QUICK (odex, dalvik-era) | |
| 0xf0 | IGET_BYTE_QUICK | INVOKE_DIRECT_EMPTY (odex, dalvik, api ≤ 13) | INVOKE_OBJECT_INIT_RANGE (odex, dalvik, api 14–15) |
| 0xf1 | IGET_CHAR_QUICK | RETURN_VOID_BARRIER (odex, art, api ≤ 22) | |
| 0xf2 | IGET_QUICK | IGET_SHORT_QUICK | |
| 0xfa | INVOKE_POLYMORPHIC (api ≥ 26) | INVOKE_SUPER_QUICK (odex, dalvik-era) | |
| 0xfb | INVOKE_POLYMORPHIC_RANGE (api ≥ 26) | INVOKE_SUPER_QUICK_RANGE | |
| 0xfc | INVOKE_CUSTOM (api ≥ 26) | IPUT_OBJECT_VOLATILE | |
| 0xfd | INVOKE_CUSTOM_RANGE (api ≥ 26) | SGET_OBJECT_VOLATILE | |
| 0xfe | CONST_METHOD_HANDLE (api ≥ 26) | SPUT_OBJECT_VOLATILE | |
| 0xff | CONST_CLASS_JUMBO (expanded, api 14–15) | CONST_METHOD_TYPE (api ≥ 28) | |

`M_EXECUTE_INLINE` (legacy 0xee, dex007/009) is **not** an options ambiguity: those dex
versions own it, and it only resolves with odex=true. The other milestone versions are
separated by dex version too.

`Opcode.candidates(v, dex)` is related but not the same question. On this snapshot it
filters the dex-version groups (dex007+dex009, dex012+dex013, dex035+), but it does not
filter api/art, so it can still list claimants outside a version's API window — e.g.
`candidates(0xed, DEX009)` returns both `THROW_VERIFICATION_ERROR` and `IPUT_CHAR_QUICK`
although neither is reachable in the dex009 API range. The open upstream change
`opcode-candidates-dex-version` makes the query exact per version/API window. The CLI's
write guard uses the option-set sweep above, not `candidates`.
