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
 * F-16 (2026-12-03 review): the matched counts were per op TYPE, so
 * two same-type ops shared one count (the second of two
 * replace-const-string ops could never report 0, hiding typos), and
 * definition renames (the rename-def bump) went to a key nothing read —
 * renaming a defined-but-unreferenced method or field renamed it but
 * reported matched: 0 plus the "found nothing" note.
 *
 * Verified live against the 0.4.0 CLI before the fix: two const-string
 * ops (second a typo) both reported matched 1 and no note; renaming an
 * unreferenced method reported matched 0.
 */
class PerOpMatchedTest {

    private static final TypeId STRING = TypeId.of("Ljava/lang/String;");

    /** A calls B.foo() and reads B.counter; B defines foo, counter and an
     * unreferenced method lone() and an unreferenced field spare. */
    static Dex buildFixture() {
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
                .withField("spare", TypeId.I, AccessFlag.PUBLIC.value())
                .withMethodBody("foo", ProtoId.of(STRING),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 1,
                        code -> code.const_string(0, "from-b").return_object(0))
                .withMethodBody("lone", ProtoId.of(STRING),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 1,
                        code -> code.const_string(0, "unreferenced").return_object(0)));
        return Dex.of(a, b);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> ops(Map<String, Object> result) {
        return (List<Map<String, Object>>) result.get("ops");
    }

    private static long matched(Map<String, Object> result, int i) {
        return ((Number) ops(result).get(i).get("matched")).longValue();
    }

    @Test
    void twoConstStringOps_reportPerOp_andTheTypoReportsZero(@TempDir Path dir)
            throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        Path opsPath = dir.resolve("ops.json");
        Files.writeString(opsPath, Json.encode(List.of(
                Json.obj("op", "replace-const-string", "old", "from-b", "new", "NEW-VALUE"),
                Json.obj("op", "replace-const-string", "old", "from-b-TYPO", "new", "nope"))),
                StandardCharsets.UTF_8);
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("p.dex").toString(), null, null, false);
        assertEquals(1, matched(result, 0), result.toString());
        assertEquals(0, matched(result, 1), "the typo op must report its own 0, "
                + "not inherit the sibling's count");
        assertEquals("matched=0 means the op found nothing — check class/method names",
                result.get("note"), "a zero somewhere keeps the explanatory note");
    }

    /** F-46 (2026-12-04 review): the counts were keyed by the op maps in a
     * HashMap, which compares them by content, so two ops with the same
     * fields shared one counter and the second, which can never find
     * anything (the first already rewrote the string), reported matched 1.
     * Observed live on 0.5.0. */
    @Test
    void twoIdenticalConstStringOps_theSecondFindsNothingAndSaysSo(@TempDir Path dir)
            throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        Path opsPath = dir.resolve("ops.json");
        Files.writeString(opsPath, Json.encode(List.of(
                Json.obj("op", "replace-const-string", "old", "from-b", "new", "NEW-VALUE"),
                Json.obj("op", "replace-const-string", "old", "from-b", "new", "NEW-VALUE"))),
                StandardCharsets.UTF_8);
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("p.dex").toString(), null, null, false);
        assertEquals(1, matched(result, 0), result.toString());
        assertEquals(0, matched(result, 1), "an identical second op must not share the first's count");
        assertEquals("matched=0 means the op found nothing — check class/method names",
                result.get("note"));
    }

    @Test
    void identicalOpsAreCountedApartEvenWithAnotherOpBetweenThem(@TempDir Path dir)
            throws Exception {
        // ops are counted by identity, not by content: the repeat of op 0 finds nothing
        // (op 0 already rewrote the string) however many other ops sit between them
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        Path opsPath = dir.resolve("ops.json");
        Files.writeString(opsPath, Json.encode(List.of(
                Json.obj("op", "replace-const-string", "old", "from-b", "new", "X"),
                Json.obj("op", "replace-const-string", "old", "unreferenced", "new", "Y"),
                Json.obj("op", "replace-const-string", "old", "from-b", "new", "X"))),
                StandardCharsets.UTF_8);
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("p.dex").toString(), null, null, false);
        assertEquals(1, matched(result, 0), result.toString());
        assertEquals(1, matched(result, 1), result.toString());
        assertEquals(0, matched(result, 2), "the repeat of op 0 finds nothing, whatever sits between them");
    }

    @Test
    void renamingAnUnreferencedMethod_reportsAtLeastOne(@TempDir Path dir)
            throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        Path opsPath = dir.resolve("ops.json");
        Files.writeString(opsPath, Json.encode(List.of(
                Json.obj("op", "rename", "target", "method", "class", "com.poc.B",
                        "name", "lone", "new_name", "lone2"))),
                StandardCharsets.UTF_8);
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("p.dex").toString(), null, null, false);
        assertTrue(matched(result, 0) >= 1,
                "a definition rename is a match; it must not report 0: " + result);
        assertNull(result.get("note"), "nothing matched 0, so there is no note");
        // and the rename actually happened
        String text = new String(Files.readAllBytes(dir.resolve("p.dex")),
                StandardCharsets.ISO_8859_1);
        assertTrue(text.contains("lone2"), "the new name is in the dex");
    }

    @Test
    void renamingAnUnreferencedField_reportsAtLeastOne(@TempDir Path dir)
            throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        Path opsPath = dir.resolve("ops.json");
        Files.writeString(opsPath, Json.encode(List.of(
                Json.obj("op", "rename", "target", "field", "class", "com.poc.B",
                        "name", "spare", "new_name", "spare2"))),
                StandardCharsets.UTF_8);
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("p.dex").toString(), null, null, false);
        assertTrue(matched(result, 0) >= 1,
                "a definition rename is a match; it must not report 0: " + result);
        assertNull(result.get("note"));
    }

    @Test
    void mixedOps_reportTheirOwnCounts(@TempDir Path dir)
            throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        Path opsPath = dir.resolve("ops.json");
        // hit + miss + hit: the counts must be 1, 0, 1 in op order
        Files.writeString(opsPath, Json.encode(List.of(
                Json.obj("op", "replace-const-string", "old", "from-b", "new", "HIT1"),
                Json.obj("op", "replace-const-string", "old", "missing-old", "new", "HIT2"),
                Json.obj("op", "replace-const-string", "old", "unreferenced", "new", "HIT3"))),
                StandardCharsets.UTF_8);
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("p.dex").toString(), null, null, false);
        assertEquals(1, matched(result, 0));
        assertEquals(0, matched(result, 1));
        assertEquals(1, matched(result, 2));
        // 0 | 1 | 1 in a DIFFERENT op order — proves the counts track the op
        // objects, not the op type
        Files.writeString(opsPath, Json.encode(List.of(
                Json.obj("op", "replace-const-string", "old", "missing-old", "new", "HIT2"),
                Json.obj("op", "replace-const-string", "old", "from-b", "new", "HIT1"),
                Json.obj("op", "replace-const-string", "old", "unreferenced", "new", "HIT3"))),
                StandardCharsets.UTF_8);
        Map<String, Object> result2 = Commands.patch(dexPath.toString(), opsPath.toString(),
                dir.resolve("p2.dex").toString(), null, null, false);
        assertEquals(0, matched(result2, 0));
        assertEquals(1, matched(result2, 1));
        assertEquals(1, matched(result2, 2));
    }
}
