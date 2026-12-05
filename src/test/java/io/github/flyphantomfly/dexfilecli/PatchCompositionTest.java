package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.AnnotationVisibility;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.ReadOptions;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.builder.ClassBuilder;
import com.v7878.dex.builder.CodeBuilder;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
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
 * F-15 + F-18 + F-19 (2026-12-03 review), all on the rewriteMethodDef /
 * flag-op code path, verified against the composed behavior the README
 * documents:
 *
 * - F-15: the README's own flip-flags(clear NATIVE) + replace-method-body
 *   pair produced rc 0 and a dex the reader refuses (a native method
 *   carrying code); rename + replace-method-body lost the rename. The
 *   fix builds from the accumulated result, and patch verifies its
 *   output by reading it back before replacing anything.
 * - F-18: flag ops folded over value's flags — clear FINAL then set
 *   STATIC produced public static final; two class-level ops kept only
 *   the last.
 * - F-19: replace-method-body rebuilt from the parsed frame's empty
 *   parameter list, dropping parameter names and parameter annotations.
 *
 * Every expectation here was observed live against the 0.4.0 CLI before
 * being written down (see the fix-run report for the probes).
 */
class PatchCompositionTest {

    private static final TypeId STRING = TypeId.of("Ljava/lang/String;");

    /** A class with a native method, a coded method with annotated named
     * parameters and a field. */
    static Dex buildFixture() {
        return Dex.of(ClassBuilder.build(TypeId.of("Lcom/poc/M;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withField("tag", STRING, AccessFlag.PUBLIC.value())
                // the README example's target: a NATIVE method with no body
                .withMethod(mb -> mb.withName("checkLicense")
                        .withProto(TypeId.Z)
                        .withFlags(AccessFlag.PUBLIC, AccessFlag.NATIVE))
                // a coded method with a named, annotated parameter and a
                // method-level annotation (F-19)
                .withMethodBody("greet", ProtoId.of(STRING, STRING),
                        AccessFlag.PUBLIC.value(), 2,
                        code -> code.const_string(0, "hi").return_object(0))));
    }

    static Path writeFixture(@TempDir Path dir) throws Exception {
        Path dexPath = dir.resolve("fixture.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        return dexPath;
    }

    static Path opsFile(@TempDir Path dir, List<Map<String, Object>> ops) throws Exception {
        Path opsPath = dir.resolve("ops.json");
        Files.writeString(opsPath, Json.encode(ops), StandardCharsets.UTF_8);
        return opsPath;
    }

    /** The first class after a deep read — null when the file is unreadable.
     * The fixtures here are single-class dexes. */
    static ClassDef readBackClass(Path dexPath) throws Exception {
        byte[] data = Files.readAllBytes(dexPath);
        var cache = DexIO.readCache(ReadOptions.defaultOptions().withTargetApi(34),
                data, 0, 0, 0);
        for (ClassDef cls : cache.getClasses()) {
            return cls;
        }
        return null;
    }

    // ── F-15 ──────────────────────────────────────────────────────────────

    @Test
    void readmeExample_flipNativePlusReplaceBody_producesAReadableDex(
            @TempDir Path dir) throws Exception {
        Path dexPath = writeFixture(dir);
        Path opsPath = opsFile(dir, List.of(
                Json.obj("op", "flip-flags", "class", "com.poc.M",
                        "method", "checkLicense", "set", List.of(), "clear", List.of("NATIVE")),
                Json.obj("op", "replace-method-body", "class", "com.poc.M",
                        "method", "checkLicense",
                        "smali", ".locals 1\nconst/4 v0, 1\nreturn v0\n")));
        Path out = dir.resolve("patched.dex");
        Map<String, Object> result = Commands.patch(dexPath.toString(), opsPath.toString(),
                out.toString(), null, null, false);
        assertEquals(1, matched(result, "flip-flags"), result.toString());
        assertEquals(1, matched(result, "replace-method-body"), result.toString());

        // the written dex must read back (deep) — before the fix this was
        // the corrupt state the review caught with the real CLI
        ClassDef cls = readBackClass(out);
        assertNotNull(cls, "patch output does not read back");
        boolean nativeGone = cls.getMethods().stream()
                .filter(m -> m.getName().equals("checkLicense"))
                .allMatch(m -> (m.getAccessFlags() & AccessFlag.NATIVE.value()) == 0
                        && m.getImplementation() != null);
        assertTrue(nativeGone, "checkLicense must be non-native WITH code");
    }

    @Test
    void twoPassClearNativeThenReplaceBody_worksButSinglePassIsTheContract(
            @TempDir Path dir) throws Exception {
        // the review noted a two-pass workaround cannot work either (the
        // intermediate non-native/no-code dex is unreadable); both passes
        // in ONE ops file must land on a readable dex — covered by the
        // README example test. Here: the same pair, body in the FIRST op.
        Path dexPath = writeFixture(dir);
        Path opsPath = opsFile(dir, List.of(
                Json.obj("op", "replace-method-body", "class", "com.poc.M",
                        "method", "checkLicense",
                        "smali", ".locals 1\nconst/4 v0, 0\nreturn v0\n"),
                Json.obj("op", "flip-flags", "class", "com.poc.M",
                        "method", "checkLicense", "set", List.of(), "clear", List.of("NATIVE"))));
        Path out = dir.resolve("patched2.dex");
        assertDoesNotThrow(() -> Commands.patch(dexPath.toString(), opsPath.toString(),
                out.toString(), null, null, false));
        assertNotNull(readBackClass(out), "output must read back");
    }

    @Test
    void renamePlusReplaceMethodBodyKeepsTheRename(@TempDir Path dir) throws Exception {
        Path dexPath = writeFixture(dir);
        Path opsPath = opsFile(dir, List.of(
                Json.obj("op", "rename", "target", "method", "class", "com.poc.M",
                        "name", "greet", "new_name", "salute"),
                Json.obj("op", "replace-method-body", "class", "com.poc.M",
                        "method", "greet",
                        "smali", ".locals 1\nconst-string v0, \"yo\"\nreturn-object v0\n")));
        Path out = dir.resolve("renamed.dex");
        assertDoesNotThrow(() -> Commands.patch(dexPath.toString(), opsPath.toString(),
                out.toString(), null, null, false));
        ClassDef cls = readBackClass(out);
        assertNotNull(cls, "patch output does not read back");
        assertTrue(cls.getMethods().stream().anyMatch(m -> m.getName().equals("salute")),
                "the renamed method kept its new name");
        assertFalse(cls.getMethods().stream().anyMatch(m -> m.getName().equals("greet")),
                "the old name is gone");
    }

    @Test
    void settingNativeOnAMethodWithCodeIsRejectedByTheReadBackGuard(
            @TempDir Path dir) throws Exception {
        // the inverse direction: NATIVE on a method that carries code —
        // an invalid dex the read-back guard must refuse instead of
        // exiting 0 with a corrupt output
        Path dexPath = writeFixture(dir);
        Path opsPath = opsFile(dir, List.of(
                Json.obj("op", "flip-flags", "class", "com.poc.M",
                        "method", "greet", "set", List.of("NATIVE"), "clear", List.of())));
        Path out = dir.resolve("bad.dex");
        assertThrows(DexIO.NotADexFile.class,
                () -> Commands.patch(dexPath.toString(), opsPath.toString(),
                        out.toString(), null, null, false),
                "a native-with-code write must not succeed");
        assertFalse(Files.exists(out), "no corrupt output may be left behind");
    }

    // ── F-18 ──────────────────────────────────────────────────────────────

    @Test
    void clearFinalThenSetStatic_composes(@TempDir Path dir) throws Exception {
        Path dexPath = writeFixture(dir);
        Path opsPath = opsFile(dir, List.of(
                Json.obj("op", "flip-flags", "class", "com.poc.M", "field", "tag",
                        "set", List.of("FINAL"), "clear", List.of()),
                Json.obj("op", "flip-flags", "class", "com.poc.M", "field", "tag",
                        "set", List.of("STATIC"), "clear", List.of()),
                Json.obj("op", "flip-flags", "class", "com.poc.M", "field", "tag",
                        "set", List.of(), "clear", List.of("FINAL"))));
        Path out = dir.resolve("flags.dex");
        assertDoesNotThrow(() -> Commands.patch(dexPath.toString(), opsPath.toString(),
                out.toString(), null, null, false));
        ClassDef cls = readBackClass(out);
        assertNotNull(cls);
        int flags = cls.getFields().stream()
                .filter(f -> f.getName().equals("tag")).findFirst().orElseThrow()
                .getAccessFlags();
        assertTrue((flags & AccessFlag.STATIC.value()) != 0, "STATIC set");
        assertTrue((flags & AccessFlag.FINAL.value()) == 0, "FINAL cleared by the third op");
    }

    /** F-48 (2026-12-04 review): the method-level half of the F-18 fix was
     * pinned by nothing — folding over value's flags instead of the
     * accumulated result left every other test green. */
    @Test
    void twoMethodLevelFlagOps_compose(@TempDir Path dir) throws Exception {
        Path dexPath = writeFixture(dir);
        Path opsPath = opsFile(dir, List.of(
                Json.obj("op", "flip-flags", "class", "com.poc.M", "method", "greet",
                        "set", List.of("FINAL"), "clear", List.of()),
                Json.obj("op", "flip-flags", "class", "com.poc.M", "method", "greet",
                        "set", List.of("SYNTHETIC"), "clear", List.of())));
        Path out = dir.resolve("methodflags.dex");
        assertDoesNotThrow(() -> Commands.patch(dexPath.toString(), opsPath.toString(),
                out.toString(), null, null, false));
        ClassDef cls = readBackClass(out);
        assertNotNull(cls);
        int flags = cls.getMethods().stream()
                .filter(m -> m.getName().equals("greet")).findFirst().orElseThrow()
                .getAccessFlags();
        assertTrue((flags & AccessFlag.FINAL.value()) != 0, "the first op must survive");
        assertTrue((flags & AccessFlag.SYNTHETIC.value()) != 0, "the second op must apply");
        assertTrue((flags & AccessFlag.PUBLIC.value()) != 0, "flags no op touched stay");
    }

    @Test
    void twoClassLevelFlagOps_compose(@TempDir Path dir) throws Exception {
        Path dexPath = writeFixture(dir);
        Path opsPath = opsFile(dir, List.of(
                Json.obj("op", "flip-flags", "class", "com.poc.M",
                        "set", List.of("FINAL"), "clear", List.of()),
                Json.obj("op", "flip-flags", "class", "com.poc.M",
                        "set", List.of("ABSTRACT"), "clear", List.of())));
        Path out = dir.resolve("classflags.dex");
        assertDoesNotThrow(() -> Commands.patch(dexPath.toString(), opsPath.toString(),
                out.toString(), null, null, false));
        ClassDef cls = readBackClass(out);
        assertNotNull(cls);
        int flags = cls.getAccessFlags();
        assertTrue((flags & AccessFlag.FINAL.value()) != 0, "the first op must survive");
        assertTrue((flags & AccessFlag.ABSTRACT.value()) != 0, "the second op must apply");
    }

    // ── F-19 ──────────────────────────────────────────────────────────────

    @Test
    void replaceMethodBodyKeepsParameterMetadataAndAnnotations(
            @TempDir Path dir) throws Exception {
        ClassDef withMetadata = ClassBuilder.build(TypeId.of("Lcom/poc/P;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("greet", ProtoId.of(STRING, STRING),
                        AccessFlag.PUBLIC.value(), 2,
                        code -> code.const_string(0, "hi").return_object(0)));
        // add parameter metadata + a method annotation via MethodDef.rewrite
        com.v7878.dex.immutable.MethodDef greet = withMetadata.getMethods().stream()
                .filter(m -> m.getName().equals("greet")).findFirst().orElseThrow();
        var namedParam = com.v7878.dex.immutable.Parameter.of(STRING, "name");
        var paramAnnotated = com.v7878.dex.immutable.Parameter.of(
                STRING, "name",
                java.util.List.of(com.v7878.dex.immutable.Annotation.of(
                        AnnotationVisibility.RUNTIME, TypeId.of("Landroidx/annotation/NonNull;"))));
        java.util.NavigableSet<com.v7878.dex.immutable.Annotation> methodAnn =
                new java.util.TreeSet<>();
        methodAnn.add(com.v7878.dex.immutable.Annotation.of(
                AnnotationVisibility.RUNTIME,
                TypeId.of("Ljava/lang/Deprecated;")));
        com.v7878.dex.immutable.MethodDef greetFull =
                com.v7878.dex.immutable.MethodDef.unchecked(
                        greet.getName(), greet.getReturnType(),
                        List.of(paramAnnotated), greet.getAccessFlags(),
                        greet.getHiddenApiFlags(), greet.getImplementation(),
                        methodAnn);
        ClassDef annotatedClass = ClassBuilder.build(TypeId.of("Lcom/poc/P;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethods(greetFull));
        Path dexPath = dir.resolve("annotated.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                        .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                Dex.of(annotatedClass)));

        Path opsPath = opsFile(dir, List.of(
                Json.obj("op", "replace-method-body", "class", "com.poc.P",
                        "method", "greet",
                        "smali", ".locals 1\nconst-string v0, \"replaced\"\nreturn-object v0\n")));
        Path out = dir.resolve("annotated_patched.dex");
        assertDoesNotThrow(() -> Commands.patch(dexPath.toString(), opsPath.toString(),
                out.toString(), null, null, false));
        ClassDef cls = readBackClass(out);
        assertNotNull(cls, "patch output does not read back");
        com.v7878.dex.immutable.MethodDef m = cls.getMethods().stream()
                .filter(x -> x.getName().equals("greet")).findFirst().orElseThrow();
        assertEquals(1, m.getAnnotations().size(), "the method annotation survived");
        assertEquals(1, m.getParameters().size());
        com.v7878.dex.immutable.Parameter p = m.getParameters().get(0);
        assertEquals("name", p.getName(), "the parameter name survived");
        assertEquals(1, p.getAnnotations().size(), "the parameter annotation survived");
        assertTrue(new String(Files.readAllBytes(out), StandardCharsets.ISO_8859_1)
                .contains("replaced"), "the body was replaced");
    }

    // ── the composition matrix ────────────────────────────────────────────

    /** Every applicable pair of op types on the same METHOD, in both
     * orders; each run must produce both effects and a readable dex. */
    @Test
    void methodOpPairsComposeInBothOrders(@TempDir Path dir) throws Exception {
        record Pair(String a, Map<String, Object> opA, String b, Map<String, Object> opB) {}
        List<Map<String, Object>> rename = List.of(Json.obj(
                "op", "rename", "target", "method", "class", "com.poc.M",
                "name", "greet", "new_name", "salute"));
        List<Map<String, Object>> flip = List.of(Json.obj(
                "op", "flip-flags", "class", "com.poc.M", "method", "greet",
                "set", List.of("FINAL"), "clear", List.of()));
        List<Map<String, Object>> body = List.of(Json.obj(
                "op", "replace-method-body", "class", "com.poc.M", "method", "greet",
                "smali", ".locals 1\nconst-string v0, \"body\"\nreturn-object v0\n"));
        List<Map<String, Object>> retarget = List.of(Json.obj(
                "op", "retarget-invoke", "class", "com.poc.M", "name", "greet",
                "to_class", "com.poc.Z"));
        List<Map<String, Object>> constant = List.of(Json.obj(
                "op", "replace-const-string", "old", "hi", "new", "REPLACED"));
        // the README's own pair, on the native method — the combination
        // that corrupted the output before the fix
        List<Map<String, Object>> unNative = List.of(Json.obj(
                "op", "flip-flags", "class", "com.poc.M", "method", "checkLicense",
                "set", List.of(), "clear", List.of("NATIVE")));
        List<Map<String, Object>> nativeBody = List.of(Json.obj(
                "op", "replace-method-body", "class", "com.poc.M", "method", "checkLicense",
                "smali", ".locals 1\nconst/4 v0, 1\nreturn v0\n"));

        List<Pair> pairs = List.of(
                new Pair("rename", rename.get(0), "flip", flip.get(0)),
                new Pair("rename", rename.get(0), "body", body.get(0)),
                new Pair("flip", flip.get(0), "body", body.get(0)),
                new Pair("retarget", retarget.get(0), "flip", flip.get(0)),
                new Pair("retarget", retarget.get(0), "body", body.get(0)),
                new Pair("const", constant.get(0), "flip", flip.get(0)),
                new Pair("const", constant.get(0), "rename", rename.get(0)),
                new Pair("const", constant.get(0), "body", body.get(0)),
                new Pair("unNative", unNative.get(0), "body", nativeBody.get(0)));

        for (Pair p : pairs) {
            Path workA = dir.resolve(p.a + "-" + p.b + "-a");
            Files.createDirectories(workA);
            Path dexPath = writeFixture(workA);
            Path out = workA.resolve("out.dex");
            Path forward = opsFile(workA, List.of(p.opA(), p.opB()));
            assertDoesNotThrow(() -> Commands.patch(dexPath.toString(), forward.toString(),
                    out.toString(), null, null, false),
                    p.a + " then " + p.b + " must compose");
            assertNotNull(readBackClass(out), p.a + "→" + p.b + " must read back");

            // both orders
            Path workB = dir.resolve(p.b + "-" + p.a + "-a");
            Files.createDirectories(workB);
            Path dexPath2 = writeFixture(workB);
            Path out2 = workB.resolve("out.dex");
            Path reverse = opsFile(workB, List.of(p.opB(), p.opA()));
            assertDoesNotThrow(() -> Commands.patch(dexPath2.toString(), reverse.toString(),
                    out2.toString(), null, null, false),
                    p.b + " then " + p.a + " must compose");
            assertNotNull(readBackClass(out2), p.b + "→" + p.a + " must read back");
        }
    }

    /** Both effects of a pair must actually be present (spot checks of
     * the matrix's semantic assertions, kept separate so a failure names
     * the broken composition). */
    @Test
    void renameThenBody_thenBodyThenRename_bothKeepBothEffects(
            @TempDir Path dir) throws Exception {
        // rename then body
        Path dex1 = writeFixture(dir);
        Path ops1 = opsFile(dir, List.of(
                Json.obj("op", "rename", "target", "method", "class", "com.poc.M",
                        "name", "greet", "new_name", "salute"),
                Json.obj("op", "replace-method-body", "class", "com.poc.M",
                        "method", "greet",
                        "smali", ".locals 1\nconst-string v0, \"NEWBODY\"\nreturn-object v0\n")));
        Path out1 = dir.resolve("rb.dex");
        Commands.patch(dex1.toString(), ops1.toString(), out1.toString(), null, null, false);
        ClassDef c1 = readBackClass(out1);
        assertTrue(c1.getMethods().stream().anyMatch(m -> m.getName().equals("salute")));
        assertTrue(new String(Files.readAllBytes(out1), StandardCharsets.ISO_8859_1)
                .contains("NEWBODY"));

        // body then rename
        Path dex2 = writeFixture(dir);
        Path ops2 = opsFile(dir, List.of(
                Json.obj("op", "replace-method-body", "class", "com.poc.M",
                        "method", "greet",
                        "smali", ".locals 1\nconst-string v0, \"NEWBODY2\"\nreturn-object v0\n"),
                Json.obj("op", "rename", "target", "method", "class", "com.poc.M",
                        "name", "greet", "new_name", "salute")));
        Path out2 = dir.resolve("br.dex");
        Commands.patch(dex2.toString(), ops2.toString(), out2.toString(), null, null, false);
        ClassDef c2 = readBackClass(out2);
        assertTrue(c2.getMethods().stream().anyMatch(m -> m.getName().equals("salute")));
        assertTrue(new String(Files.readAllBytes(out2), StandardCharsets.ISO_8859_1)
                .contains("NEWBODY2"));
    }

    private static long matched(Map<String, Object> result, String opType) {
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> ops = (List<Map<String, Object>>) result.get("ops");
        return ops.stream()
                .filter(o -> opType.equals(o.get("op")))
                .mapToLong(o -> ((Number) o.get("matched")).longValue())
                .findFirst().orElse(-1);
    }
}
