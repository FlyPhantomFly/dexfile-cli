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
}
