# Vendored DexFile/Smali — upstream `dev` @ `b0a4837`

Built from [vova7878/DexFile](https://github.com/vova7878/DexFile) `dev` @ `b0a4837`
("Implement lambda opcodes" — the `dev` tip **when this was vendored**; upstream `dev`
has since advanced past it — `f004430`, "Add support for milestone dex writing",
verified 2026-12-03 via the GitHub API, so this snapshot is NOT the current tip. It
carries what the CLI needs: `Opcode.candidates(int[, DexVersion])`, the response to
dexfile-cli's ambiguity report, and the lambda opcodes). Built with:

```
JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64
git clone --recursive --branch dev https://github.com/vova7878/DexFile && cd DexFile
git checkout b0a4837
sh gradlew jar -x javadoc      # → build/libs/DexFile.jar, smali/build/libs/smali.jar
```

Why vendored: upstream has **no release containing these changes** (GitHub tags stop at
v1.7.1; Maven Central's latest release is v1.6.1; `main` == v1.7.1 — verified 2026-11-30
against `git ls-remote --tags` and the Maven metadata, and re-verified 2026-12-03:
tags still stop at v1.7.1 and `main` still equals it). What the vendored snapshot adds
over v1.7.1:

- the Android 7.x **lambda opcodes** (0xf3–0xf9: invoke-lambda, capture-variable,
  create-lambda, liberate-variable, box-lambda, unbox-lambda; Format25x is new), gated
  behind a new `withLambdaInstructions` option valid at api 24–25
- `Opcode.candidates(int)` / `candidates(int, DexVersion)` — public claimant queries
  (the response to the era-ambiguity report)

**Revert plan:** when upstream tags the next release (v1.8.0+), delete this directory,
restore the two `implementation("io.github.vova7878:...")` Maven pins and bump them.
