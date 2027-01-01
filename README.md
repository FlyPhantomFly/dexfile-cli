# dexfile-cli

A command-line tool for working with Android dex files: inspect them, search and disassemble a whole APK, pull dexes out of it, convert between dex versions, apply small targeted patches, assemble a class from smali, validate a dex's linkage and method bodies, merge dexes back into one, split a big dex under the 64K-reference limit, and put a dumped dex back in order: repair its header, see which methods lost their code, take the code from a second dump. All the format-heavy lifting is done by [DexFile](https://github.com/vova7878/DexFile) and [Smali](https://github.com/vova7878/DexFile/tree/main/smali) (Vladimir Kozelkov's `com.v7878` libraries); this repo wraps them in a single self-contained jar with 17 subcommands.

Every invocation prints exactly one JSON object on stdout; human-readable logs go to stderr. That contract is deliberate — the tool is meant to be driven by scripts and other programs, not poked at interactively.

```
$ java -jar dexfile-cli.jar info hello.dex
{"version":"DEX035","target_api":34,"compact":false,"container":false,"detected":"flat",
 "counts":{"classes":1,"methods":4,"fields":2,"strings":14,"types":7,
 "map_items":13,"method_handles":0,"call_sites":0},
 "shape":{"bytes":736,"bytes_per_class":736,"carrier":false,
 "reason":"736 bytes per class"},"file":"hello.dex"}
```

## How this differs from the DexFile repo

If you were looking for the library itself, that's [vova7878/DexFile](https://github.com/vova7878/DexFile) — this is not it, and it's not a fork either. None of the dex-format code lives here: the build takes `DexFile` and `Smali` v1.8.0 from Maven Central, and this project adds the command-line shell around them.

| | DexFile (upstream) | dexfile-cli (this repo) |
| --- | --- | --- |
| Shape | Java library (`com.v7878.dex.*`) — you write Java/Kotlin against its API | Runnable CLI — 17 subcommands, no code to write |
| Output | In-process objects you consume however you like | One JSON object per run on stdout, logs on stderr, fixed exit codes |
| Reading | Reads whatever you point it at: flat dex, containers, cdex | Same, plus a magic-scan fallback that hunts for dex/cdex magics anywhere in the file (vdex-era cdex, packer-shuffled dex, dey-embedded dex) and an API ladder (34 → 28 → 21 → 19 → min; the pre-release 007/009/012/013 pin to their era api) that retries the read under different target-API interpretations, odex instructions always enabled |
| APKs | — | `outline`, `disassemble`, `xrefs`, `strings`, `methods`, `hierarchy`, `validate` and `patch` take the APK itself; `extract` pulls out every `*.dex` entry (041 containers get split into parts) |
| Patching | Full rewriter API (`DexRewriter`) | `patch` drives that rewriter for you from a JSON ops file — no rewriter boilerplate |
| Smali | `SmaliIO` API | `assemble`: one smali text file → dex |
| Splitting | `DexIO.balanceAll` | `split`: same balancer, wired to write the parts out |
| Build | Gradle build with a Java 17 toolchain | Selects an installed Java 17 toolchain itself and compiles with `options.release = 17`; the launcher JDK does not affect the jar |
| Distribution | Gradle/Maven dependency | One fat jar via Shadow — `java -jar`, no install step |

What deliberately does **not** differ: format support. Every read/write capability (007–041, odex instructions, cdex, containers) comes from DexFile unchanged. If the library can't do it, neither can the CLI. The one CLI-level policy on top is that `--to 007|009|012|013` is a same-version round-trip; cross-version rewrites go through 035+.

## Build

```
sh gradlew shadowJar        # → build/libs/dexfile-cli.jar
```

The wrapper downloads Gradle 9.8.1 on first run. The build selects a Java 17 toolchain itself (Gradle auto-detects an installed JDK 17), so the jar is reproducible with JDK 17 whichever JDK runs Gradle; at runtime any JRE 17+ is fine.

**The jar is reproducible:** entry timestamps are fixed and entry order is stable (set explicitly in the build), so rebuilding a tagged release reproduces the released artifact's sha256 byte-for-byte (checked for v0.3.0, v0.4.0, v0.5.0, v0.5.1, v0.6.0, v0.6.1, v0.6.2, v0.6.3, v0.8.0, v0.8.1, v0.8.2, v0.8.3, v0.8.4, v0.9.0, v0.10.0 and v0.10.1 on Linux; a Windows build differs in the zip "made by" platform byte). A release's own hash belongs in its release notes, written when the tag is cut: any source change after that point changes it.

**Dependencies:** `DexFile` and `Smali` v1.8.0, `AndroidMisc` v1.0.1 and the ANTLR runtime 4.13.2, all from Maven Central. Smali's POM also asks for the full ANTLR tool; the build excludes it, because running the generated parser needs only the runtime and the tool makes the jar 16 MB larger.

## Usage

```
java -jar build/libs/dexfile-cli.jar <subcommand> [options]
```

| Subcommand | What it does |
| --- | --- |
| `info <dex\|container\|vdex>` | version, target API, class/method/field/string counts; `--classes` adds a sorted class list (first 100, or `--limit N`) — and switches to a full-model read, see below. `shape` says whether the size fits the class count: `carrier: true` means no classes, or over 1 MiB per class, so look for a payload rather than code. A 041 container gets one `shape` for the whole file |
| `extract <apk\|dex\|vdex>` | pull every `*.dex` entry into a directory (default `<input>_dex_extract`); entry names that escape the output directory (`..`, absolute) are skipped and reported in `skipped`, never written outside it; entries that would land on the same file (duplicate names, aliases like `sub/../classes.dex`, or a flat entry named like a container part) are each written under their own `.dupN` name with a `duplicate_entry` warning, and a container part that would collide is renamed with `renamed_from` set, so nothing is overwritten; entries over `--max-entry-mb` (default 256 MiB) are refused the same way. `skipped` carries a `reason` per entry: `escapes_out_dir`, `bad_name`, `too_large`, `cannot_write` (the entry's own name cannot be written: a path component over 255 bytes, or a name that needs a folder where a file already sits, as `classes.dex/x.dex` does), `unreadable_entry` (the zip entry cannot be read), `invalid_dex` (a dex or 041 container that does not read, with the library's `error`) or `not_a_dex` (its bytes are not dex content; nothing is written). A bare input that is not a dex fails with `not_a_dex`, rc 3. A write that fails for a reason outside the archive (the target is a directory, the disk is full) is still a usage error, rc 2 |
| `convert <in> --to 007…041\|cdex001` | read any supported version → write the target version. The modern versions are cross-version rewrites; `007`/`009`/`012`/`013` are same-version milestone round-trips only (convert to 035+ to rewrite). `cdex001` writes a standalone artifact, not a loadable dex |
| `patch <in> --ops <ops.json>` | apply the ops described below; `--dry-run` reports what each op matches and which methods it touches, and writes nothing |
| `assemble <smali_file>` | one smali class → dex |
| `split <dex>` | shard the class list across dex files under the 64K-reference limit; the balancer picks the part count |
| `validate <in>` | linkage + method-body diagnostics over a self-contained classpath: duplicate classes, super-is-interface, member-reference resolution errors, per-method analysis failures. Framework classes are outside the classpath — those references are counted `references_unknown`, never flagged. `--max-issues N` caps the shown list (default 200); `issues_total` and `truncated` keep the count honest. `header` says whether each dex header (`file_size`, `header_size`, checksum, signature) matches its bytes; a mismatch does not change `ok`. A section map that does not describe the file is an error (`bad_map`): Android refuses such a dex |
| `merge <dex...>` | the reverse of `split`: concatenate class lists into one dex, refusing class collisions across inputs. `--allow-cdex` writes standalone cdex; `--api 35` writes a single-component DEX041 container |
| `repair <dex>` | make a dumped dex's header describe its bytes again: `file_size`, checksum and signature, plus `header_size` and the endian tag when they were zeroed. Nothing else changes. Writes `<input>.repaired.dex` unless you pass `--out` |
| `coverage <in>` | how many methods that should have code do, and which do not. Reads dexes the other commands refuse because of it |
| `recover <base> <restored>` | take the method bodies a dump lacks from a second dump that has them. Writes `<base>.recovered.dex` unless you pass `--out` |
| `version` (or `--version`) | this build's version and the DexFile release it carries |
| `disassemble <in> --class <name>` | the class's smali; `--method NAME` (with `--descriptor '(I)V'` for one overload) gives only that method, `--out FILE` writes the text to a file. The smali goes straight back into `assemble`, `add-class` or `replace-method-body`, with one exception: annotations on the parameters of an abstract or interface method (see Honest limits) |
| `xrefs <in> --class <name>` | every instruction that refers to the class or a member of it, with the calling method, opcode and code offset. `--method` or `--field` (and `--descriptor`) narrows it to one member, a comma-separated `--class` asks about several classes in one run, and `--string TEXT` finds the users of an exact string, static field values included. `--reflections` lists the classes loaded by name instead, and `--args` (with `--class` and `--method`) lists the constants that reach each argument of each call, see below |
| `strings <in>` | the string tables, filtered by `--regex`; `--usage` keeps only strings that code or a static field uses and names the users |
| `methods <in>` | methods by `--class-filter`, `--method-filter` and `--flag NATIVE`; `--calls` adds callers and callees, also for framework methods the code calls |
| `hierarchy <in> --class <name>` | the class's `superclasses` up to the first one outside the input (marked `external`), its `interfaces` (with those of its superclasses), its `subclasses` with their `depth` and, for an interface, its `implementers` (`direct`, or `via` the superclass that implements it, also through an interface that extends it), across every dex of an APK. A class the input only refers to, such as a framework class, is marked `external`: its superclasses and interfaces are not known, the classes below it are, and when nothing extends or implements it the lists are empty and a `note` says so. `--method NAME` (with `--descriptor`) adds `overrides`: each of those classes that declares the method, with `trivial` and a `trivial_reason`. `--limit` caps each list (`*_total` counts all) |
| `outline <in> --class <name>` | per-class outline without decompiling — descriptor, super, interfaces, formatted access flags, fields (name/type/flags), methods (name/descriptor/flags/registers), annotation count, dex version; class names are Java-style dotted or descriptors, like the patch ops |

`<in>` is a dex, a dex 041 container or an APK. An APK means its root `classes.dex`, `classes2.dex`, `classes3.dex`… entries in load order, the names ART loads (`classes1.dex` or `classes02.dex` are not read), and rows then carry a `dex` field. `xrefs`, `strings`, `methods`, `hierarchy`, `coverage` and `recover` list 200 rows unless you pass `--limit N`; `total` always counts everything. A dex entry or class that cannot be read is reported in `skipped` or `unreadable_classes`, never dropped silently.

A body is `trivial` when, skipping `nop` (debug info is not an instruction), it is exactly one of: `return-void`; `const/4 vX, 0` or `1` then `return vX`; `const/4 vX, 0` then `return-object vX` (null); `return`, `return-wide` or `return-object` of a parameter register (`p0` of an instance method is `this`); and, only with `--trivial-throw`, `new-instance vX, T`, optional constants into other registers, `invoke-direct` of `T.<init>` on `vX`, `throw vX`. A method with no code (abstract or native) has `no_code: true`. This is a shape check on one method: a body that calls a helper which does nothing is not trivial.

Options:

* `--out PATH` — where to write. Defaults are sensible-ish (`app.vdex` → `app.035.dex`, directories `<input>_dex_extract` and `<input>_split`), but note that **`patch` overwrites its input file when you omit `--out`** — pass `--out` or keep a copy.
* `--max-issues N` — `validate`'s shown-issue cap (default 200). The result always carries `issues_total`, `issues_shown` and `truncated`.
* `--allow-cdex` — `merge` output as standalone cdex (a conversion/analysis artifact, not PathClassLoader-loadable on-device).
* `--api N` — pin the target-API interpretation. Without it, the reader climbs an API ladder (34, 28, 21, 19, then the version's API window newest-first; the pre-release dexes 007/009/012/013 pin to their era api). Odex instructions are always enabled on reads and writes: the runtime accepts every opcode it supports regardless of the dex version carrying it. (APIs 19 and 20 shipped both Dalvik and ART — the library accepts either `art` setting there; this CLI reads them as dalvik-era.) You'll see which interpretation won in the output: `target_api` plus a `detected` value like `wrapped@30`. A plain 035 file reports `target_api: 34` because that interpretation read it first; a real-ART cdex with legacy hidden-API bits packed into field flags falls through to api 28, where they decrypt. Pin it with `--api` if you want a specific one. An api outside the input version's window (`--api 21` on a DEX041 container) is a usage error, exit 2.
* `--era dalvik\|art` — pin the runtime era on reads and writes instead of letting the api ladder choose (`api > 20` means art). Needed when an odex file's content only makes sense in one era; see the ambiguity note under Honest limits. An era the input's version cannot be read in (`--era dalvik` on DEX038 and later, or on a container) is a usage error, exit 2.
* `--scan` — `info`: walk every instruction body and report `odex_instructions` plus the era-ambiguous bytes with their alternative decodings. Forces a full-model read.
* `--allow-ambiguous-odex` — proceed past an era-ambiguity refusal (the result carries a `warning` naming the bytes and both decodings). Prefer `--era` first.
* `--max-entry-mb N` — `extract`'s per-entry cap in MiB (default 256; `0` disables). An oversized entry is skipped and reported, not loaded.
* `--args-file FILE` — a UTF-8 file containing a JSON array of strings that replaces the argument list. For non-ASCII arguments under a C locale: the JVM decodes argv before the program starts, so a wrapper can pass `--class com.t.Ünï` reliably only through this file (non-ASCII *file paths* still need a UTF-8 locale — that limitation is reported as a usage error with the hint). A file that is not valid JSON is a usage error too.
* Flags accept `--flag value` or `--flag=value`; an unknown flag (including a single-dash token like `-o` — this CLI has no short flags), or a value flag with no value, is a usage error (exit 2).
* A flag the subcommand does not take (`info --usage`, `strings --calls`, `repair --api`) is a usage error too (exit 2); the message lists the flags that subcommand takes. `--api` and `--era` go with every subcommand but `repair` and `version`, `--args-file` with all.
* Plain `info` walks only the section tables — fast, but it can't catch content that only fails at full materialization (those quickened opcodes, packed field flags). `info --classes`, `convert`, `patch` and `split` force the full model, so their ladder answer is the one that actually survives touching every class.

Exit codes: `0` ok, `1` unexpected error, `2` usage, `3` not-a-dex (no readable dex magic), `4` invalid-dex (the file starts with a dex magic and is broken; the error carries the library's own reason), `5` ambiguous-odex (an era-ambiguous write would change an instruction's meaning — pin `--era` or pass `--allow-ambiguous-odex`). Errors also land as JSON on stdout, e.g. `{"error":"no readable dex magic found (flat, container, or wrapped)","kind":"not_a_dex"}`.

### Patch ops

`ops.json` is a JSON array (a `{"ops": [...]}` wrapper works too), applied in a single rewrite pass; a file that is not valid JSON is a usage error, exit 2:

```json
[
  {"op": "replace-const-string", "old": "https://old.example.com/api",
                                 "new": "https://10.0.2.2:8080/api"},
  {"op": "rename", "target": "class", "class": "com.example.Foo",
                   "new_name": "com.example.Bar"},
  {"op": "retarget-invoke", "class": "com.example.Foo", "name": "greet",
                            "to_class": "com.example.Helper"},
  {"op": "flip-flags", "class": "com.example.Foo", "method": "checkLicense",
                       "set": [], "clear": ["NATIVE"]},
  {"op": "replace-method-body", "class": "com.example.Foo", "method": "checkLicense",
   "smali": "<method smali text>"},
  {"op": "return-constant", "class": "com.example.Foo", "method": "isPremium", "value": true},
  {"op": "add-method", "class": "com.example.Foo", "smali": "<a full .method block>"},
  {"op": "add-class", "smali": "<a full class>"},
  {"op": "delete-class", "class": "com.example.Ads"}
]
```

Worth knowing:

* Class names are Java-style dotted (`com.example.Foo`); the descriptor smali prints (`Lcom/example/Foo;`) names the same class.
* `rename` on a class rewrites the class def and every type, field and method reference to it inside that dex (not text: generic `Signature` annotations and strings keep the old name). All renames of one ops file apply to the names the input has, so two classes can swap names. A rename onto a name that is already taken, for a class or for a member with the same signature, is refused; references in the app's *other* dexes are only updated when you patch the APK, not one dex of it.
* `rename` on a virtual method renames the methods it overrides and the ones that override it, listed in `also_renamed`; references through a subclass that inherits the member follow. Renaming an override of a `java.lang.Object` method, onto one of Object's methods, or onto a name that would create a new override (also through a subclass that implements an interface with that method) is refused. `outside_hierarchy` names parents that are not in the input (framework classes): if one of them declares the method, the override is lost.
* Each reference in the input must reach the same member after a rename. A new name an ancestor already has would take over the references to the ancestor's member, and a subclass that has the new name would take the references re-pointed through it: both are refused, for fields and static methods too.
* A new name must be one the dex format allows: letters, digits, `$`, `-`, `_` and most non-ASCII characters, with spaces only when the output is DEX 040 or later. A class name is such names joined by `.` or `/`; `retarget-invoke`'s `to_class` must be one too, so it cannot be an array type. A field may be named in angle brackets, a method may not: those are kept for constructors and class initializers.
* `replace-const-string` matches a whole string in code and in static field values (`matched_in` splits the count). Add `"annotations": true` for annotation values.
* Every op on a method or field takes an optional `"descriptor"` (`(I)V`, or a field's type) to pick one overload.
* `return-constant` replaces the body with one that returns `value`; a native method becomes a normal one. Object types take `null`, or a string where the type allows it. An abstract method is refused.
* `add-class` puts the class in the first dex, or in the one `"dex": "classes2.dex"` names.
* An APK is never changed: `patch app.apk --out DIR` writes the dexes that changed into `DIR` under their entry names (default `app_patched`) and lists them in `changed`. A container keeps its parts.
* `flip-flags` takes standard flag names (`PUBLIC`, `STATIC`, `NATIVE`, …) or `0x…` hex values, with `set` and `clear` lists; at class level when you give neither `method` nor `field`. An unknown flag name is a usage error, even in an op that matches nothing. Making a method non-`NATIVE` and replacing its body is a common pair.
* `replace-method-body` accepts a bare body fragment or a full `.method … .end method` block (`SmaliIO.parseMethod`). A bare fragment replaces the body of every method with that name. A full block's header must name the method's own `name(params)return` (for example `foo(II)V`), which also picks one overload; its flags and a trailing comment are ignored. A header that fits no method installs nothing: that op reports `matched: 0`, and `left_alone` lists the same-named methods it skipped. Registers are numbered for the method as it is: in a static method `p0` is the first parameter. Only the code is replaced: the method's access flags and hidden-API flags survive the swap (the smali text cannot express them; use `flip-flags` to change flags).
* On a cdex input, `patch` re-writes to DEX037, not 035 — cdex doesn't record the dex version it was converted from (just a one-bit flags field: 0 = the source was a 035, 1 = later), and dex037 (introduced in API 24) covers the cdex era with room to spare. On a milestone input (007/009/012/013), `patch` writes DEX035: the code has been converted to the modern instruction set, which the milestone writers cannot hold. The JSON's `version_from`/`version_to` always tell you what actually happened.
* The result reports a `matched` count per op — every op reports its own count, even two ops with the same fields (the second of two identical string replacements reports 0), and a definition rename counts for the op that requested it (renaming an unreferenced method or field reports ≥ 1). `matched: 0` means that op found nothing — almost always a name typo (the explanatory note is only attached when something actually matched 0; a fully-matching patch carries no note).
* `new_unresolved_references` appears when the result refers to members its own classes do not have, other than those the input already missed (followed through this pass's renames), with the counts, `new` among them, and a sample. `references_to_deleted_classes` appears when the result still refers to classes a `delete-class` op removed, with those classes and a sample of the member references. Treat either as a broken patch until you have looked.

### Dumped and unpacked dexes

A dex taken from memory often has a stale or wiped header, and a packer may have taken the code out of its methods. The usual order is `repair`, `coverage`, `recover`:

```
java -jar dexfile-cli.jar repair dump.dex                     # → dump.repaired.dex
java -jar dexfile-cli.jar coverage dump.repaired.dex          # recovery_rate, without_code
java -jar dexfile-cli.jar recover dump.repaired.dex later.dex # → dump.repaired.recovered.dex
```

* `repair` works on raw bytes, so it accepts a `file_size` the other commands refuse. The result has the fields `before` and `after`, `changed`, and `reads_back`, which says whether the file reads as a dex now. A dump that is cut short is still written, with `reads_back: false`.
* When a dex is followed by other bytes and its checksum and signature match without them, `repair` leaves the header alone and says so in `warnings`: counting those bytes in would break a header that is right.
* `repair` refuses cdex and 041 containers, a file that does not start with a dex magic, and a `header_size` that is wrong but not zero.
* `coverage` sorts methods into `native`, `abstract`, `present`, `missing` (no code), `zeroed` (no instructions, or only zeros, which no real method is) and `malformed` (the code offset does not name a code item). `recovery_rate` is `present` out of the methods that should have code.
* `recover` pairs methods by class, name and descriptor, so the two dumps may have different id tables. It fills in `missing`, `zeroed` and `malformed` methods and leaves the rest alone. A method neither dump has code for stays without code and is listed in `unrecovered_methods` with the reason; run `recover` again on the output with another dump.
* ART refuses a dex with a wrong checksum or `file_size`, or with a method that should have code and has none. It does not check the signature (tried on Android 16).

`xrefs --reflections` follows the name passed to `Class.forName` and `loadClass` back through moves, casts and branches. Each call lists the constants that can reach it in `targets`, and in `unresolved` where a name that is not a constant comes from. All names found are in the top-level `targets`.

`xrefs --args` uses the same walk for every argument of every call to one method. Each call lists `args`, one entry per argument register with its `type`, `receiver: true` on the object a non-static call is made on, and the `values` that can reach it: `string`, `int` and `long` (with `hex`), `float` and `double` (read from the constant's bits, as the descriptor says), `class` (`const-class`), `null`, `array` (a `new-array` filled by `fill-array-data` in the same method, as little-endian `hex` with its `element_width`), `static_field` (an `sget` of a `static final` field with an initial value in the input, shown with `resolved: true` and its `value`), or `unresolved` with a `reason`: `parameter`, `field`, `return value`, `new object`, `array`, `computed`, `too deep`, `undefined register`, `unreachable code`, `method handle` or `method does not analyze`. Both constants of a branch merge are listed; a value a loop changes shows its start and `computed`. `unresolved_total` counts calls with an unresolved argument other than the receiver.

## Honest limits

* This CLI is a thin shell; all format capability comes from DexFile. This repo has a JUnit suite (`sh gradlew test`) and android-re-mcp's tests run the released jar, but no test run makes your particular file a verified case — if you convert or patch something you care about, sanity-check it (compare `info` counts before/after, then decompile the result before you trust it).
* Round-trips re-serialize: the semantic content survives, the byte layout does not. Don't rely on offsets or expect byte-identical output.
* **Odex opcodes are written verbatim — with one guarded exception.** The runtime accepts every instruction it supports regardless of the dex version carrying it, so `convert`/`patch`/`split` write odex opcodes (odex instructions are enabled on every write) instead of refusing. Checked on a 19 MB Android 12 boot vdex (not in this repo): it reads as wrapped CDEX001 at the api-28 interpretation, where legacy hidden-API bits packed into field flags decrypt, with 6,293 classes and 154,424 odex instructions, and `convert --to 037` writes a dex that reads back with the same class count. The results report an `odex_instructions` count and a note — quickened references (`invoke-virtual-quick`, `iget/iput-quick`) carry raw vtable/field offsets, so analysis tools can only show them as unresolved (baksmali 3 annotates them as comments; DexFile ships a smali printer that handles odex/legacy/expanded opcodes natively).
* **Era-ambiguous odex bytes are the exception, and the CLI now guards them.** Some odex bytes decode as *different instructions* depending on the reader's dalvik-vs-art era — 28 such bytes exist for DEX035 with odex enabled (22 without the lambda window; e.g. `0xed` is `iput-char-quick` under art-era options and `throw-verification-error` under dalvik-era options; the ambiguous bytes present in a file are what `info --scan` reports). The file carries no era info, so the read ladder's guess decides. When such an instruction is present and the write's api/era differs from the read's, `convert`/`patch`/`merge`/`split` now **refuse** (kind `ambiguous_odex`, exit 5) instead of silently re-encoding a different meaning; `--era dalvik|art` pins the interpretation on read and write, and `--allow-ambiguous-odex` proceeds with an explicit warning. Non-ambiguous odex opcodes remain verbatim-safe. `info --scan` reports the counts without converting.
* **Legacy ≠ odex.** The m-prefixed instructions in the milestone dexes (007/009/012/013) are the standard *legacy* set of their era, not odex — the library's `LegacyRewriter` converts them to the modern format, and the CLI applies it automatically before a modern write. Verified against real HTC Sooner framework files: flat dex009 (2,412 classes) and dex013 (2,910) convert to 037 and baksmali decompiles every class; the dey odex wrappers carry genuine dalvik-era odex opcodes on top (e.g. `invoke-direct-empty`, encodable only at api ≤ 13), so those want a dalvik-era target — `--to 035` converts them (82,959 odex instructions written verbatim), while `--to 037` refuses honestly, naming the opcode and suggesting the right target range.
* **Milestone conversion is a round-trip.** Reading covers `dex007`–`dex041`; `convert --to 007|009|012|013` writes the input's own version back (there is no cross-version rewrite between milestone formats), while `convert --to 035+` runs `LegacyRewriter`. Cross-version milestone targets and modern → milestone are usage errors. `patch` on a milestone input writes DEX035 (see Patch ops).
* vdex from the newest ART (v27+ containers, Android 13+) carries **no embedded dex** — the dex lives in the APK. The magic scan honestly reports "no readable dex magic" for those. Everything older that embeds cdex or dex parts reads (see above).
* cdex can only be *written* as a standalone file, which isn't loadable via `PathClassLoader` on-device — treat it as a conversion/analysis artifact. `convert --to cdex001` and `merge --allow-cdex` are the opt-ins for writing it. For standard targets, DEX037 (introduced in API 24) is the right landing for cdex-era content: cdex doesn't record the dex version it was converted from — just a one-bit flags field (0 = the source was a DEX035, 1 = later) — and the difference is verification semantics, not opcodes: DEX035 forbids default methods in interfaces and doesn't require classes in topological order (super before sub — cycles are even representable, though unloadable), while 037+ enforces the order. `patch` rewrites cdex to 037 by default; for `convert`, pass `--to 037`.
* `info`, `convert`, `split` and `merge` want a single dex. Hand them a 041 container and they'll tell you to run `extract` or `convert` first; hand them an APK and they refuse it and name `extract` (they used to answer about whichever dex the magic scan found first in an APK whose entries are stored uncompressed).
* `xrefs` matches the class an instruction names, and the exception type of a `.catch` handler (reported with `op: ".catch"` at the address it guards). A call through a subclass names the subclass, and reflection is invisible to `--class`.
* `xrefs --reflections` is static and looks at one method at a time: a name that is decrypted, built or passed in stays in `unresolved`, and so does one read from a field. Reflection through method handles or native code is not followed.
* `xrefs --args` has the same scope: one method, no constants passed in from a caller, no field written at run time, no `StringBuilder` or other string building. A `static final` field is resolved only from the initial value the dex stores (compilers often inline such constants anyway), and an array only from `fill-array-data`. A call through a subclass names the subclass, so ask for that class too.
* `hierarchy` reads the classes in the input only. For an `external` class it cannot say what the framework adds, and `trivial` is a shape check on one body: a method that calls a helper which does nothing is not trivial.
* `repair` fixes the header, not content: it does not check the section map (`validate` does), `data_size` or the payload, and a repaired header does not make a damaged dex valid.
* `coverage` checks that a code item is whole, not that its instructions mean anything: a body that is encrypted in place counts as `present`. `validate` is the next check. Coverage and `recover` read DEX035 and later, `recover` flat dexes only; neither reads cdex.
* `info`'s `carrier` is a rule of thumb: it tells you what to look at next, and one huge class can trip it.
* **`validate` is not the ART verifier.** The section map is checked by ART's own rules (Android 16), for DEX035 and later. A dex with a `bad_map` issue can often be rebuilt with `convert`, which writes a new map; `repair` leaves the map alone. For the rest it runs DexFile's `ClassPath`/`analysis` package over only the classes in the input: a reference whose hierarchy leaves it (framework classes) is non-determinable and counted in `references_unknown`, never reported as broken. When the hierarchy ends at `java.lang.Object` inside the file, a member nobody declares is an `unresolved_method`/`unresolved_field` error. When it leaves the file, such a member is counted in `missing_in_known_class` with a sample: usually inherited framework members, sometimes a broken reference. Quickened odex instructions are not analyzable (`analysis_failed` names the limitation). Treat findings as diagnostics, not a runtime verdict.
* **An APK flagged "encrypted" is read anyway.** Setting bit 0 of a zip entry's general-purpose flags makes `ZipFile` refuse the whole archive (`invalid CEN header (encrypted entry)`) while ART ignores it, so packers set it to stop tools. When, and only when, that is what stops the reader, the archive is retried on a temporary copy with the bit cleared, and `extract` says so in `notes`. A genuinely corrupt zip still fails.
* **A wrapper holding several dexes reports them all.** A vdex can hold more than one dex; the magic scan used to answer with the first that read. `extract` writes each one from its own offset, cut to its own `file_size`, as `<name>.partN.dex`. A compact dex (cdex) is reported but not written — its strings and code live in a shared section outside that size, so the slice is not a dex on its own: run `convert` for those.
* **Parameter annotations on an abstract or interface method do not round-trip.** `disassemble` prints them as comments and `assemble` drops them, and standard smali carrying them is refused with `no viable alternative at input '.param'` — it is the DexFile Smali grammar, not this CLI. 74 methods of TermuxTasker 0.6.0 are affected. Patching another part of such a class keeps them, because only the text you hand back loses them: round-trip the class through `disassemble`/`assemble` and they are gone.
* **`merge` does not rebalance.** It refuses duplicate classes across inputs and writes one dex; if any id section exceeds the 64K limit the write fails with the section named. Split the inputs first and merge each shard. `--api 35` produces a single-component DEX041 container, which is still subject to the per-component limits.

## Community

<p align="center">
  <a href="https://t.me/+WeB9czfzI54zNWY5">
    <img src="https://img.shields.io/badge/Telegram-Reverse%20Engineering%20Discussion-2CA5E0?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram: Reverse Engineering Discussion" />
  </a><br />
  <a href="https://t.me/Fly_Phantom_Fly">
    <img src="https://img.shields.io/badge/Telegram-%40Fly__Phantom__Fly-26A5E4?style=for-the-badge&logo=telegram&logoColor=white" alt="Telegram: @Fly_Phantom_Fly" />
  </a>
</p>

## Credits

* **FlyPhantomFly** ([github.com/FlyPhantomFly](https://github.com/FlyPhantomFly)) — this CLI.
* **AndroidDecryptHub** ([decrypthub/AndroidDecryptHub](https://github.com/decrypthub/AndroidDecryptHub), MIT) — the carrier rule in `info` follows its `classifyDexArtifact`.
* **Vladimir Kozelkov** ([vova7878](https://github.com/vova7878)) — [DexFile](https://github.com/vova7878/DexFile), [Smali](https://github.com/vova7878/DexFile/tree/main/smali) and AndroidMisc. They're bundled in the jar and this project wouldn't exist without them — the CLI is about 7,600 lines on top of their work.
* DexFile v1.8.0 added the milestone versions, the Android 7.x lambda opcodes (the CLI turns them on for api 24–25, read and write), the `IndexedSet`/`IndexedMap` model and the version-aware `Opcode.candidates` claimant query.

License for this repo is MIT (© FlyPhantomFly) — see [LICENSE](LICENSE), which also carries the third-party notice for the bundled libraries.
