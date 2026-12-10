# Vendored DexFile/Smali — upstream `dev` @ `5f12c35`

Built from [vova7878/DexFile](https://github.com/vova7878/DexFile) `dev` @ `5f12c35`
("Fix ClassHeader reading for milestone dexes" — the `dev` tip when this was vendored).
Built with:

```
JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
git clone --recursive --branch dev https://github.com/vova7878/DexFile && cd DexFile
git checkout 5f12c35
sh gradlew jar -x javadoc      # → build/libs/DexFile.jar, smali/build/libs/smali.jar
```

Why vendored: upstream has no release containing these changes. GitHub tags and Maven
Central stop at v1.7.1; `main` is now the merge of `dev` (PR #27) but still untagged.

What this snapshot adds over v1.7.1:

- **Milestone dexes**: reading `dex\n007` and `dex\n012` alongside `009`/`013`, legacy
  annotations and parameter names, the ClassHeader fix, and writing for every standard
  version including the four milestones
- the Android 7.x **lambda opcodes** (0xf3–0xf9), gated behind
  `withLambdaInstructions` at api 24–25
- `Opcode.candidates(int)` / `candidates(int, DexVersion)` claimant queries, made
  version-aware in this snapshot
- the `IndexedSet`/`IndexedMap` model collections and their `equals`/`hashCode` fix,
  the `Raw10tt`/`Raw20tt`/`Wrapper50tt` formats, new emitters and `class_size_hint`
- performance and correctness work across the reader, writer and rewriter

`io.github.vova7878:AndroidMisc` v1.0.1 and the ANTLR runtime 4.13.2 stay Maven
dependencies (the vendored POMs are not read for `files()` dependencies).

**Revert plan:** when upstream tags the next release (v1.8.0+), delete this directory,
restore the two `implementation("io.github.vova7878:...")` Maven pins and bump them.
