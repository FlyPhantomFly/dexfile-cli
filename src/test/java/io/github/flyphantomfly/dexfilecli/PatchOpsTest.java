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
