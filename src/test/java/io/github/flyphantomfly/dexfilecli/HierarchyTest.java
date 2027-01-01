package io.github.flyphantomfly.dexfilecli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static io.github.flyphantomfly.dexfilecli.ApkReadsTest.bytes;
import static io.github.flyphantomfly.dexfilecli.ApkReadsTest.zip;
import static org.junit.jupiter.api.Assertions.*;

/** DXF-4, hierarchy: up, down, implementers and trivial overrides. */
@SuppressWarnings("unchecked")
class HierarchyTest {

    static final String TRUST = """
            .class public interface abstract Lh/Trust;
            .super Ljava/lang/Object;
            .method public abstract check()V
            .end method
            """;
    static final String SUB_TRUST = """
            .class public interface abstract Lh/SubTrust;
            .super Ljava/lang/Object;
            .implements Lh/Trust;
            """;
    static final String BASE = """
            .class public Lh/Base;
            .super Ljava/lang/Object;
            .implements Lh/Trust;
            .method public check()V
                .registers 1
                return-void
            .end method
            """;
    static final String MID = """
            .class public Lh/Mid;
            .super Lh/Base;
            """;
    static final String LEAF = """
            .class public Lh/Leaf;
            .super Lh/Mid;
            .implements Ljava/lang/Runnable;
            .method public check()V
                .registers 2
                const-string v0, "checked"
                invoke-static {v0}, Lh/Log;->d(Ljava/lang/String;)V
                return-void
            .end method
            .method public run()V
                .registers 1
                return-void
            .end method
            """;
    static final String OTHER = """
            .class public Lh/Other;
            .super Ljava/lang/Object;
            .implements Lh/SubTrust;
            .method public check()V
                .registers 3
                new-instance v0, Ljava/lang/UnsupportedOperationException;
                const-string v1, "no"
                invoke-direct {v0, v1}, Ljava/lang/UnsupportedOperationException;-><init>(Ljava/lang/String;)V
                throw v0
            .end method
            """;
    static final String UNRELATED = """
            .class public Lh/Unrelated;
            .super Ljava/lang/Object;
            .method public check()V
                .registers 1
                return-void
            .end method
            """;

    @TempDir
    Path dir;

    private Path dex(String... smali) throws Exception {
        return Files.write(dir.resolve("h.dex"), bytes(smali));
    }

    private Path all() throws Exception {
        return dex(TRUST, SUB_TRUST, BASE, MID, LEAF, OTHER, UNRELATED);
    }

    private static Map<String, Object> run(Path in, String cls, String method, boolean trivialThrow, int limit) {
        return HierarchyCommand.hierarchy(in.toString(), cls, method, null, trivialThrow, limit, null, null);
    }

    private static List<Map<String, Object>> rows(Map<String, Object> out, String key) {
        return (List<Map<String, Object>>) out.get(key);
    }

    private static List<Object> names(Map<String, Object> out, String key) {
        return rows(out, key).stream().map(r -> r.get("class")).toList();
    }

    @Test
    void superclassesRunUpAThreeLevelChainAndNameTheFirstOneOutside() throws Exception {
        Map<String, Object> out = run(all(), "h.Leaf", null, false, 200);
        assertEquals(List.of("h.Mid", "h.Base", "java.lang.Object"), names(out, "superclasses"));
        assertEquals(true, rows(out, "superclasses").get(2).get("external"));
        assertNull(rows(out, "superclasses").get(1).get("external"));
    }

    @Test
    void interfacesIncludeThoseOfTheSuperclassesAndMarkTheOnesOutside() throws Exception {
        Map<String, Object> out = run(all(), "h.Leaf", null, false, 200);
        assertEquals(List.of("java.lang.Runnable", "h.Trust"), names(out, "interfaces"));
        assertEquals(true, rows(out, "interfaces").get(0).get("external"));
        assertEquals(false, out.get("interface"));
    }

    @Test
    void subclassesAreTransitiveWithTheirDepth() throws Exception {
        Map<String, Object> out = run(all(), "h.Base", null, false, 200);
        assertEquals(List.of("h.Mid", "h.Leaf"), names(out, "subclasses"));
        assertEquals(List.of(1, 2), rows(out, "subclasses").stream().map(r -> r.get("depth")).toList());
        assertFalse(out.containsKey("implementers"), "a class has no implementers list");
    }

    @Test
    void implementersOfAnInterfaceAreDirectThroughASubinterfaceAndThroughASuperclass() throws Exception {
        Map<String, Object> out = run(all(), "h.Trust", null, false, 200);
        assertEquals(true, out.get("interface"));
        List<Map<String, Object>> impl = rows(out, "implementers");
        assertEquals(List.of("h.Base", "h.Other", "h.Mid", "h.Leaf"), names(out, "implementers"));
        assertEquals(true, impl.get(0).get("direct"));
        assertEquals(true, impl.get(1).get("direct"), "h.Other implements h.SubTrust, which extends h.Trust");
        assertEquals(false, impl.get(3).get("direct"));
        assertEquals("h.Base", impl.get(3).get("via"));
    }

    @Test
    void aClassSplitAcrossTwoDexesOfAnApkIsFollowed() throws Exception {
        String apk = zip(dir.resolve("a.apk"), "classes.dex", bytes(TRUST, BASE, MID), "classes2.dex", bytes(LEAF));
        Map<String, Object> out = HierarchyCommand.hierarchy(apk, "h.Trust", "check", null, false, 200, null, null);
        Map<String, Object> leaf = rows(out, "implementers").stream()
                .filter(r -> r.get("class").equals("h.Leaf")).findFirst().orElseThrow();
        assertEquals("classes2.dex", leaf.get("dex"));
        assertEquals("h.Base", leaf.get("via"));
        assertEquals(2, out.get("dexes_scanned"));
        Map<String, Object> up = HierarchyCommand.hierarchy(apk, "h.Leaf", null, null, false, 200, null, null);
        assertEquals(List.of("h.Mid", "h.Base", "java.lang.Object"), names(up, "superclasses"));
        assertEquals("classes.dex", rows(up, "superclasses").get(0).get("dex"));
    }

    @Test
    void overridesListEveryDeclaringClassInTheResultWithItsTrivialFlag() throws Exception {
        Map<String, Object> out = run(all(), "h.Trust", "check", false, 200);
        List<Map<String, Object>> over = rows(out, "overrides");
        assertEquals(List.of("h.Trust", "h.Base", "h.Other", "h.Leaf"), names(out, "overrides"));
        assertEquals(true, over.get(0).get("no_code"));
        assertEquals(true, over.get(1).get("trivial"));
        assertEquals("return-void", over.get(1).get("trivial_reason"));
        assertEquals(false, over.get(2).get("trivial"), "a throw is trivial only with --trivial-throw");
        assertEquals(false, over.get(3).get("trivial"));
        assertFalse(names(out, "overrides").contains("h.Unrelated"), "a class outside the result is not listed");
    }

    @Test
    void trivialThrowCountsABodyThatOnlyThrowsANewException() throws Exception {
        Map<String, Object> over = rows(run(all(), "h.Other", "check", true, 200), "overrides").get(0);
        assertEquals(true, over.get("trivial"));
        assertEquals("throws new java.lang.UnsupportedOperationException", over.get("trivial_reason"));
    }

    @Test
    void theLimitCapsEachListAndSetsTruncated() throws Exception {
        Map<String, Object> out = run(all(), "h.Trust", "check", false, 1);
        assertEquals(1, rows(out, "implementers").size());
        assertEquals(4, out.get("implementers_total"));
        assertEquals(true, out.get("truncated"));
        assertEquals(false, run(all(), "h.Trust", "check", false, 200).get("truncated"));
    }

    @Test
    void anInterfaceTheInputOnlyImplementsStillHasItsImplementersAndOverrides() throws Exception {
        Map<String, Object> out = run(dex(BASE, MID, LEAF), "h.Trust", "check", false, 200);
        assertEquals(true, out.get("external"));
        assertEquals(true, out.get("interface"));
        assertEquals(List.of(), out.get("superclasses"));
        assertEquals(List.of("h.Base", "h.Mid", "h.Leaf"), names(out, "implementers"));
        assertEquals("h.Base", rows(out, "implementers").get(2).get("via"));
        assertEquals(List.of("h.Base", "h.Leaf"), names(out, "overrides"));
    }

    @Test
    void aSuperclassTheInputOnlyExtendsStillHasItsSubclasses() throws Exception {
        Map<String, Object> out = run(dex(MID, LEAF), "h.Base", null, false, 200);
        assertEquals(true, out.get("external"));
        assertEquals(false, out.get("interface"));
        assertEquals(List.of("h.Mid", "h.Leaf"), names(out, "subclasses"));
        assertEquals(List.of(1, 2), rows(out, "subclasses").stream().map(r -> r.get("depth")).toList());
        assertFalse(out.containsKey("implementers"));
    }

    @Test
    void aClassNothingInTheInputNamesIsAnEmptyAnswerWithANote() throws Exception {
        Map<String, Object> out = run(all(), "javax.net.ssl.X509TrustManager", "checkServerTrusted", false, 200);
        assertEquals(true, out.get("external"));
        assertNull(out.get("interface"), "neither extended nor implemented: not known");
        assertEquals(List.of(), out.get("subclasses"));
        assertEquals(List.of(), out.get("overrides"));
        assertFalse(out.containsKey("implementers"));
        assertTrue(((String) out.get("note")).contains("no class in it extends or implements it"));
    }

    // ── the trivial patterns, one method each, and near misses ──

    static final String PATTERNS = """
            .class public Lt/P;
            .super Ljava/lang/Object;
            .method public a()V
                .registers 1
                nop
                return-void
            .end method
            .method public b()Z
                .registers 2
                const/4 v0, 0x1
                return v0
            .end method
            .method public c()Z
                .registers 2
                const/4 v0, 0x0
                return v0
            .end method
            .method public d()Ljava/lang/Object;
                .registers 2
                const/4 v0, 0x0
                return-object v0
            .end method
            .method public static e(Ljava/lang/Object;)Ljava/lang/Object;
                .registers 1
                return-object p0
            .end method
            .method public f(I)I
                .registers 2
                return p1
            .end method
            .method public g()Ljava/lang/Object;
                .registers 1
                return-object p0
            .end method
            .method public n1()Z
                .registers 2
                const/4 v0, 0x2
                return v0
            .end method
            .method public n2(Ljava/lang/Object;)Ljava/lang/Object;
                .registers 3
                move-object v0, p1
                return-object v0
            .end method
            .method public n3()Ljava/lang/Object;
                .registers 2
                const/4 v0, 0x1
                return-object v0
            .end method
            .method public n4()I
                .registers 2
                return v0
            .end method
            .method public n5()V
                .registers 2
                new-instance v0, Ljava/lang/IllegalStateException;
                invoke-direct {v0}, Ljava/lang/IllegalStateException;-><init>()V
                invoke-static {}, Lt/P;->a()V
                throw v0
            .end method
            """;

    private String reason(Path in, String method, boolean trivialThrow) {
        Map<String, Object> row = rows(run(in, "t.P", method, trivialThrow, 200), "overrides").get(0);
        assertEquals(row.containsKey("trivial_reason"), row.get("trivial"), row.toString());
        return (String) row.get("trivial_reason");
    }

    @Test
    void eachTrivialPatternIsRecognisedWithItsReason() throws Exception {
        Path in = dex(PATTERNS);
        assertEquals("return-void", reason(in, "a", false), "nop is skipped");
        assertEquals("returns 1", reason(in, "b", false));
        assertEquals("returns 0", reason(in, "c", false));
        assertEquals("returns null", reason(in, "d", false));
        assertEquals("returns p0", reason(in, "e", false));
        assertEquals("returns p1", reason(in, "f", false));
        assertEquals("returns p0 (this)", reason(in, "g", false));
    }

    @Test
    void nearMissesAreNotTrivial() throws Exception {
        Path in = dex(PATTERNS);
        assertNull(reason(in, "n1", false), "const/4 2 is not a boolean constant");
        assertNull(reason(in, "n2", false), "a copy before the return is a second instruction");
        assertNull(reason(in, "n3", false), "return-object of a non-zero constant");
        assertNull(reason(in, "n4", false), "a local register is not a parameter");
        assertNull(reason(in, "n5", true), "a call between the constructor and the throw");
    }

    @Test
    void theCliTakesItsFlagsAndRefusesDescriptorWithoutMethod() throws Exception {
        Path in = all();
        assertEquals(0, Main.run(new String[]{"hierarchy", in.toString(), "--class", "h.Trust", "--method", "check",
                "--descriptor", "()V", "--trivial-throw", "--limit", "5"}));
        assertThrows(Commands.UsageException.class,
                () -> Main.run(new String[]{"hierarchy", in.toString(), "--class", "h.Trust", "--descriptor", "()V"}));
        assertThrows(Commands.UsageException.class,
                () -> Main.run(new String[]{"hierarchy", in.toString()}));
    }
}
