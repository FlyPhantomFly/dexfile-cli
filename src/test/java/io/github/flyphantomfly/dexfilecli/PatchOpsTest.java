package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.builder.ClassBuilder;
import com.v7878.dex.builder.CodeBuilder;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.FieldId;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.TypeId;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * C1: a patch rename must rename the DEFINITION (MethodDef/FieldDef) and
 * retarget every CALL SITE through class renames — not just the id tables.
 * Reproduced before the fix: matched counts were reported, but outline of the
 * renamed class still listed the old method/field names and the string
 * table held both old and new names (the call sites pointed at a class
 * that no longer exists).
 */
class PatchOpsTest {

    private static final TypeId STRING = TypeId.of("Ljava/lang/String;");

    /** A calls B.foo() and reads B.counter; B defines both. */
    private static Dex buildFixture() {
        MethodId fooId = MethodId.of(TypeId.of("Lcom/poc/B;"), "foo", ProtoId.of(STRING));
        FieldId counterId = FieldId.of(TypeId.of("Lcom/poc/B;"), "counter", TypeId.I);
        ClassDef a = ClassBuilder.build(TypeId.of("Lcom/poc/A;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("callB", ProtoId.of(STRING),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 2,
                        code -> code.invoke(CodeBuilder.InvokeKind.STATIC, fooId)
                                .move_result_object(0)
                                .sget(1, counterId)
                                .return_object(0)));
        ClassDef b = ClassBuilder.build(TypeId.of("Lcom/poc/B;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withField("counter", TypeId.I,
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value())
                .withMethodBody("foo", ProtoId.of(STRING),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 1,
                        code -> code.const_string(0, "from-b").return_object(0)));
        return Dex.of(a, b);
    }

    /** A one-class dex used as generic valid input by other tests. */
    static com.v7878.dex.immutable.Dex trivialDex() {
        return Dex.of(ClassBuilder.build(TypeId.of("Lcom/poc/T;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("hi", ProtoId.of(TypeId.V),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 0,
                        CodeBuilder::return_void)));
    }

    /** D1: the ops the rename test does not cover, with matched counts AND
     * resulting content (outline / string-table re-read). All observed live
     * before being written down (round-8 Part D). */
    @Test
    void replaceConstStringRewritesTheTable(@TempDir Path dir) throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                        .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        Map<String, Object> op = Json.obj("op", "replace-const-string",
                "old", "from-b", "new", "REPLACED");
        Path opsPath = dir.resolve("ops.json");
        Files.writeString(opsPath, Json.encode(List.of(op)), StandardCharsets.UTF_8);
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("p.dex").toString(), null, null, false);
        assertEquals(1, matched(result), result.toString());
        String text = new String(Files.readAllBytes(dir.resolve("p.dex")),
                StandardCharsets.ISO_8859_1);
        assertTrue(text.contains("REPLACED"), "the new string is in the table");
        assertFalse(text.contains("from-b"), "the old string is gone");
    }

    @Test
    void retargetInvokeRewritesCallSites(@TempDir Path dir) throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                        .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        Map<String, Object> op = Json.obj("op", "retarget-invoke",
                "class", "com.poc.B", "name", "foo", "to_class", "com.poc.Z");
        Path opsPath = dir.resolve("ops.json");
        Files.writeString(opsPath, Json.encode(List.of(op)), StandardCharsets.UTF_8);
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("p.dex").toString(), null, null, false);
        assertEquals(1, matched(result), result.toString());
        String text = new String(Files.readAllBytes(dir.resolve("p.dex")),
                StandardCharsets.ISO_8859_1);
        assertTrue(text.contains("Lcom/poc/Z;"), "the call site points at the new class");
    }

    @Test
    void flipFlagsRewritesAccessFlags(@TempDir Path dir) throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                        .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        Map<String, Object> op = Json.obj("op", "flip-flags",
                "class", "com.poc.B", "method", "foo",
                "set", List.of("FINAL"), "clear", List.of("PUBLIC"));
        Path opsPath = dir.resolve("ops.json");
        Files.writeString(opsPath, Json.encode(List.of(op)), StandardCharsets.UTF_8);
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("p.dex").toString(), null, null, false);
        assertEquals(1, matched(result), result.toString());
        Map<String, Object> outline = Commands.outline(dir.resolve("p.dex").toString(),
                "com.poc.B", null, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> methods = (List<Map<String, Object>>) outline.get("methods");
        assertEquals("static final", methods.get(0).get("flags"),
                "set FINAL + clear PUBLIC must both land (the method was public static)");
    }

    /** N2 regression: a full ".method … .end method" smali block parses (it
     * did not at 0.3.0 — 'line 4:21: unexpected end of input'): the header
     * line is stripped and the inner body goes through the synthetic frame.
     * The access-flag behavior is N3's test (next commit). */
    @Test
    void replaceMethodBodyParsesFullMethodBlocks(@TempDir Path dir) throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                        .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        Path opsPath = dir.resolve("ops.json");
        String fullSmali = ".method public static foo()Ljava/lang/String;\n"
                + "    .locals 1\n"
                + "    const-string v0, \"new-body\"\n"
                + "    return-object v0\n"
                + ".end method";
        Files.writeString(opsPath, Json.encode(List.of(
                Json.obj("op", "replace-method-body", "class", "com.poc.B",
                        "method", "foo", "smali", fullSmali))), StandardCharsets.UTF_8);
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("p.dex").toString(), null, null, false);
        assertEquals(1, matched(result), result.toString());
        Map<String, Object> outline = Commands.outline(dir.resolve("p.dex").toString(),
                "com.poc.B", null, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> methods = (List<Map<String, Object>>) outline.get("methods");
        assertEquals(1, methods.size());
        String text = new String(Files.readAllBytes(dir.resolve("p.dex")),
                StandardCharsets.ISO_8859_1);
        assertTrue(text.contains("new-body"), "the full block's body must land in the dex");
    }

    /** N3 regression: the original access flags are preserved when the body
     * is replaced (at the N2 commit a bare fragment replaced 'public static'
     * with the synthetic frame's 'public synthetic', silently breaking static
     * call sites). Both the bare-fragment and the full-method form must keep
     * the method's own flags; changing flags is flip-flags' job. */
    @Test
    void replaceMethodBodyKeepsAccessFlags(@TempDir Path dir) throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                        .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        String fullSmali = ".method public static foo()Ljava/lang/String;\n"
                + "    .locals 1\n"
                + "    const-string v0, \"new-body\"\n"
                + "    return-object v0\n"
                + ".end method";
        String bareSmali = ".locals 1\nconst-string v0, \"new-body\"\nreturn-object v0";
        for (String[] form : List.of(new String[]{"bare", bareSmali}, new String[]{"full", fullSmali})) {
            Path opsPath = dir.resolve(form[0] + ".json");
            Files.writeString(opsPath, Json.encode(List.of(
                    Json.obj("op", "replace-method-body", "class", "com.poc.B",
                            "method", "foo", "smali", form[1]))), StandardCharsets.UTF_8);
            Path out = dir.resolve(form[0] + ".dex");
            Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                    out.toString(), null, null, false);
            assertEquals(1, matched(result), result.toString());
            Map<String, Object> outline = Commands.outline(out.toString(),
                    "com.poc.B", null, null);
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> methods = (List<Map<String, Object>>) outline.get("methods");
            assertEquals("public static", methods.get(0).get("flags"),
                    form[0] + ": the original access flags must be preserved");
            String text = new String(Files.readAllBytes(out), StandardCharsets.ISO_8859_1);
            assertTrue(text.contains("new-body"), form[0] + ": the new body is in the dex");
        }
    }

    // ── F-49 (2026-12-04 review) ──────────────────────────────────────────
    // The .method header of a full block used to be discarded: a block written
    // for foo(II)V was installed into foo()V, and into every other overload of
    // the name, with rc 0 and matched 1 (observed live on 0.4.0 and 0.5.0: the
    // untouched foo()V came back with the new block's .registers).

    /** O has two methods named foo: a public final foo()V and a public foo(II)V. */
    private static Dex overloadFixture() {
        ClassDef o = ClassBuilder.build(TypeId.of("Lcom/poc/O;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("foo", ProtoId.of(TypeId.V),
                        AccessFlag.PUBLIC.value() | AccessFlag.FINAL.value(), 2,
                        code -> code.const_string(0, "zero-arg-body").return_void())
                .withMethodBody("foo", ProtoId.of(TypeId.V, TypeId.I, TypeId.I),
                        AccessFlag.PUBLIC.value(), 4,
                        code -> code.const_string(0, "two-arg-body").return_void()));
        return Dex.of(o);
    }

    private static final String NEW_TWO_ARG = ".method public static foo(II)V\n"
            + "    .registers 5\n"
            + "    const-string v0, \"NEW-two\"\n"
            + "    return-void\n"
            + ".end method";

    private static Map<String, Object> patchOverloads(Path dir, Dex dex, String name, Object... ops)
            throws Exception {
        Path dexPath = dir.resolve("in_" + name + ".dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true), dex));
        Path opsPath = dir.resolve(name + ".json");
        Files.writeString(opsPath, Json.encode(List.of(ops)), StandardCharsets.UTF_8);
        return Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve(name + ".dex").toString(), null, null, false);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> methodOf(Path dex, String descriptor) {
        Map<String, Object> outline = Commands.outline(dex.toString(), "com.poc.O", null, null);
        return ((List<Map<String, Object>>) outline.get("methods")).stream()
                .filter(m -> descriptor.equals(m.get("descriptor"))).findFirst().orElseThrow();
    }

    private static Object firstOp(Map<String, Object> result, String key) {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> ops = (List<Map<String, Object>>) result.get("ops");
        return ops.get(0).get(key);
    }

    private static String textOf(Path dex) throws Exception {
        return new String(Files.readAllBytes(dex), StandardCharsets.ISO_8859_1);
    }

    private static Object replaceBody(String smali) {
        return Json.obj("op", "replace-method-body", "class", "com.poc.O", "method", "foo", "smali", smali);
    }

    @Test
    void aFullBlocksHeaderSelectsTheOverloadItReplaces(@TempDir Path dir) throws Exception {
        Map<String, Object> result = patchOverloads(dir, overloadFixture(), "sel", replaceBody(NEW_TWO_ARG));
        assertEquals(1, ((Number) firstOp(result, "matched")).intValue(), result.toString());
        assertEquals(List.of("foo()V"), firstOp(result, "left_alone"));
        Path out = dir.resolve("sel.dex");
        assertEquals(5, ((Number) methodOf(out, "(II)V").get("registers")).intValue(),
                "the block landed in foo(II)V");
        assertEquals("public", methodOf(out, "(II)V").get("flags"), "its own flags, not the header's");
        assertEquals(3, ((Number) methodOf(out, "()V").get("registers")).intValue(),
                "foo()V keeps its own body (2 locals + this)");
        assertEquals("public final", methodOf(out, "()V").get("flags"));
        String text = textOf(out);
        assertTrue(text.contains("NEW-two"));
        assertTrue(text.contains("zero-arg-body"), "the other overload's body is untouched");
    }

    @Test
    void aHeaderThatNamesNoExistingMethodInstallsNothingAndSaysWhy(@TempDir Path dir) throws Exception {
        Dex onlyZeroArg = Dex.of(ClassBuilder.build(TypeId.of("Lcom/poc/O;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("foo", ProtoId.of(TypeId.V), AccessFlag.PUBLIC.value(), 2,
                        code -> code.const_string(0, "zero-arg-body").return_void())));
        Map<String, Object> result = patchOverloads(dir, onlyZeroArg, "none", replaceBody(NEW_TWO_ARG));
        assertEquals(0, ((Number) firstOp(result, "matched")).intValue(), result.toString());
        assertEquals(List.of("foo()V"), firstOp(result, "left_alone"));
        String note = String.valueOf(result.get("note"));
        assertTrue(note.startsWith("matched=0 means the op found nothing"), note);
        assertTrue(note.contains(".method header") && note.contains("left_alone"), note);
        Path out = dir.resolve("none.dex");
        assertEquals(3, ((Number) methodOf(out, "()V").get("registers")).intValue(),
                "unchanged: 2 locals + this, not the block's 5");
        assertFalse(textOf(out).contains("NEW-two"), "the block was installed nowhere");
    }

    @Test
    void aMatchingHeaderStillReplacesAndKeepsTheMethodsFlags(@TempDir Path dir) throws Exception {
        // the header's flags and a trailing comment do not matter; its name and signature do
        String block = ".method public static foo()V # copied from the decompile\n"
                + "    .registers 3\n    const-string v0, \"NEW-zero\"\n    return-void\n.end method";
        Dex onlyFinal = Dex.of(ClassBuilder.build(TypeId.of("Lcom/poc/O;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("foo", ProtoId.of(TypeId.V),
                        AccessFlag.PUBLIC.value() | AccessFlag.FINAL.value(), 2,
                        code -> code.const_string(0, "zero-arg-body").return_void())));
        Map<String, Object> result = patchOverloads(dir, onlyFinal, "match", replaceBody(block));
        assertEquals(1, ((Number) firstOp(result, "matched")).intValue(), result.toString());
        assertNull(firstOp(result, "left_alone"), "nothing was skipped, so nothing is listed");
        assertNull(result.get("note"));
        Path out = dir.resolve("match.dex");
        assertEquals(3, ((Number) methodOf(out, "()V").get("registers")).intValue());
        assertEquals("public final", methodOf(out, "()V").get("flags"));
        assertTrue(textOf(out).contains("NEW-zero"));
    }

    @Test
    void aBareFragmentStillReplacesEveryOverloadOfTheName(@TempDir Path dir) throws Exception {
        // no header, nothing to select by: the documented name-only behavior stays
        Map<String, Object> result = patchOverloads(dir, overloadFixture(), "bare",
                replaceBody(".registers 6\nconst-string v0, \"NEW-bare\"\nreturn-void"));
        assertEquals(2, ((Number) firstOp(result, "matched")).intValue(), result.toString());
        assertNull(firstOp(result, "left_alone"));
        Path out = dir.resolve("bare.dex");
        assertEquals(6, ((Number) methodOf(out, "()V").get("registers")).intValue());
        assertEquals(6, ((Number) methodOf(out, "(II)V").get("registers")).intValue());
    }

    @Test
    void aHeaderWithoutASignatureIsAUsageError(@TempDir Path dir) throws Exception {
        Commands.UsageException e = assertThrows(Commands.UsageException.class,
                () -> patchOverloads(dir, overloadFixture(), "nosig",
                        replaceBody(".method public foo\n    .registers 2\n    return-void\n.end method")));
        assertTrue(String.valueOf(e.getMessage()).contains("signature"), e.getMessage());
    }

    @Test
    void aHeaderMayNameTheMethodBeforeOrAfterTheSamePassesRenames(@TempDir Path dir) throws Exception {
        // rename foo -> bar, then replace the body of "foo": the block may be headed with
        // the name the method has now (bar) or the one the op was written against (foo)
        for (String name : List.of("bar", "foo")) {
            Object rename = Json.obj("op", "rename", "target", "method", "class", "com.poc.O",
                    "name", "foo", "new_name", "bar");
            Map<String, Object> result = patchOverloads(dir, overloadFixture(), "ren_" + name,
                    rename, replaceBody(NEW_TWO_ARG.replace("foo(II)V", name + "(II)V")));
            @SuppressWarnings("unchecked")
            List<Map<String, Object>> ops = (List<Map<String, Object>>) result.get("ops");
            assertEquals(1, ((Number) ops.get(1).get("matched")).intValue(), name + ": " + result);
            assertEquals(List.of("foo()V"), ops.get(1).get("left_alone"), name);
            assertTrue(textOf(dir.resolve("ren_" + name + ".dex")).contains("NEW-two"), name);
        }
    }

    private static int matched(Map<String, Object> result) {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> ops = (List<Map<String, Object>>) result.get("ops");
        return ops == null ? -1 : ((Number) ops.get(0).get("matched")).intValue();
    }

    @Test
    void renameRenamesDefinitionsAndCallSites(@TempDir Path dir) throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                        .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));

        Path opsPath = dir.resolve("ops.json");
        Files.writeString(opsPath, """
                [{"op": "rename", "target": "method", "class": "com.poc.B", "name": "foo", "new_name": "renamedFoo"},
                 {"op": "rename", "target": "field", "class": "com.poc.B", "name": "counter", "new_name": "renamedCounter"},
                 {"op": "rename", "target": "class", "class": "com.poc.B", "new_name": "com.poc.B2"}]
                """, StandardCharsets.UTF_8);

        Path outPath = dir.resolve("patched.dex");
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                outPath.toString(), null, null, false);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> ops = (List<Map<String, Object>>) result.get("ops");
        assertNotNull(ops);

        // the definition is renamed: outline of the RENAMED class lists the new names
        Map<String, Object> outline = Commands.outline(outPath.toString(), "com.poc.B2", null, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> methods = (List<Map<String, Object>>) outline.get("methods");
        assertEquals(List.of("renamedFoo"), methods.stream().map(m -> m.get("name")).toList(),
                "method definition must carry the new name");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> fields = (List<Map<String, Object>>) outline.get("fields");
        assertEquals(List.of("renamedCounter"), fields.stream().map(f -> f.get("name")).toList(),
                "field definition must carry the new name");

        // the call sites are retargeted: the string table must hold no stale
        // reference — no old class descriptor, no old member names
        String text = new String(Files.readAllBytes(outPath), StandardCharsets.ISO_8859_1);
        assertFalse(text.contains("Lcom/poc/B;"), "stale class descriptor must be gone");
        for (String stale : List.of("foo", "counter")) {
            // as a standalone string-table entry (NUL-terminated) it must not appear
            assertFalse(text.contains(stale + "\u0000"), "stale name '" + stale
                    + "' must be gone from the string table");
        }
        assertTrue(text.contains("Lcom/poc/B2;"), "renamed class descriptor present");
        assertTrue(text.contains("renamedFoo"), "renamed method present");
        assertTrue(text.contains("renamedCounter"), "renamed field present");
    }

    @Test
    void missingRequiredFieldsAreUsageErrors(@TempDir Path dir) throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                        .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));

        // each of these used to slip through: rename without new_name wrote
        // the literal string "null" into the dex with rc=0; retarget-invoke
        // without to_class "matched"; replace-const-string without new wrote
        // null; flip-flags without set/clear was a silent no-op
        List<String> bad = List.of(
                "[{\"op\": \"rename\", \"target\": \"method\", \"class\": \"com.poc.B\", \"name\": \"foo\"}]",
                "[{\"op\": \"rename\", \"target\": \"method\", \"class\": \"com.poc.B\", \"name\": \"foo\", \"new_name\": 3}]",
                "[{\"op\": \"rename\", \"target\": \"package\", \"class\": \"com.poc.B\", \"new_name\": \"x\"}]",
                "[{\"op\": \"retarget-invoke\", \"class\": \"com.poc.B\", \"name\": \"foo\"}]",
                "[{\"op\": \"replace-const-string\", \"old\": \"from-b\"}]",
                "[{\"op\": \"flip-flags\", \"class\": \"com.poc.B\"}]",
                "[{\"op\": \"flip-flags\", \"class\": \"com.poc.B\", \"method\": \"foo\", \"field\": \"counter\", \"set\": [\"FINAL\"]}]",
                "[{\"op\": \"replace-method-body\", \"class\": \"com.poc.B\", \"method\": \"foo\"}]");
        for (String opsJson : bad) {
            Path opsPath = dir.resolve("bad.json");
            Files.writeString(opsPath, opsJson, StandardCharsets.UTF_8);
            Commands.UsageException e = assertThrows(Commands.UsageException.class,
                    () -> Commands.patch(dexPath.toString(), opsPath.toString(),
                            dir.resolve("never.dex").toString(), null, null, false),
                    "expected a usage error for: " + opsJson);
            assertTrue(String.valueOf(e.getMessage()).length() > 5);
        }

        // the well-formed variant still matches; F-16 counts per OP, and a
        // rename op now counts both its rewritten call site (A→B.foo) and
        // the definition rename itself, so op[0] reports 2 (was 1 under the
        // per-type map, which silently ignored the rename-def bump)
        Path opsPath = dir.resolve("ok.json");
        Files.writeString(opsPath, """
                [{"op": "rename", "target": "method", "class": "com.poc.B", "name": "foo", "new_name": "renamedFoo"},
                 {"op": "flip-flags", "class": "com.poc.B", "method": "renamedFoo", "set": ["FINAL"]}]
                """, StandardCharsets.UTF_8);
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("ok.dex").toString(), null, null, false);
        assertEquals(2, ((Number) ((Map<?, ?>) ((List<?>) result.get("ops")).get(0)).get("matched")).intValue(),
                "1 call-site rename + 1 definition rename");
    }
}
