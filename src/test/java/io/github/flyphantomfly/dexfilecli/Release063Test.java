package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.smali.SmaliIO;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The 0.6.3 fixes. On 0.6.2: a class rename left the old type in call sites and
 * field references and validate answered ok; a swap or a rename to the same name
 * never returned; A->B with B->C sent A's callers to C; a rename onto a taken
 * name wrote a duplicate class or dropped a member; a broken dex was not_a_dex.
 */
class Release063Test {

    private static final String FOO = """
            .class public Lp/Foo;
            .super Ljava/lang/Object;
            .method public static foo()V
                .registers 1
                return-void
            .end method
            """;
    private static final String BAR = """
            .class public Lp/Bar;
            .super Ljava/lang/Object;
            .field public static f:Lp/Foo;
            .method public static foo()V
                .registers 1
                return-void
            .end method
            .method public static take(Lp/Foo;)V
                .registers 1
                return-void
            .end method
            .method public static other(I)V
                .registers 1
                return-void
            .end method
            .method public static run([Lp/Foo;)V
                .registers 1
                invoke-virtual {p0}, [Lp/Foo;->clone()Ljava/lang/Object;
                sget-object p0, Lp/Bar;->f:Lp/Foo;
                invoke-static {p0}, Lp/Bar;->take(Lp/Foo;)V
                invoke-static {}, Lp/Foo;->foo()V
                return-void
            .end method
            """;

    @TempDir
    Path dir;

    private Path dex(String... smali) throws Exception {
        Path out = dir.resolve("in.dex");
        Files.write(out, DexIO.write(Dex.of(Stream.of(smali).map(SmaliIO::parseClass).toList())));
        return out;
    }

    private Map<String, Object> patch(Path in, Object... ops) throws Exception {
        Path opsFile = Files.writeString(dir.resolve("ops.json"), Json.encode(Arrays.asList(ops)));
        return assertTimeoutPreemptively(Duration.ofSeconds(20), () -> Commands.patch(in.toString(),
                opsFile.toString(), dir.resolve("out.dex").toString(), null, null, false));
    }

    private String smali(String cls) throws Exception {
        Dex dex = DexIO.read(Files.readAllBytes(dir.resolve("out.dex")));
        return dex.getClasses().stream().filter(c -> c.getType().getName().equals(cls))
                .map(SmaliIO::printClass).findFirst().orElseThrow();
    }

    private static Map<String, Object> renameClass(String from, String to) {
        return Json.obj("op", "rename", "target", "class", "class", from, "new_name", to);
    }

    private static Map<String, Object> renameMember(String target, String name, String to) {
        return Json.obj("op", "rename", "target", target, "class", "p.Bar", "name", name, "new_name", to);
    }

    private static void assertHas(String text, String... wanted) {
        for (String w : wanted) {
            assertTrue(text.contains(w), w + " missing from:\n" + text);
        }
    }

    @Test
    void classRenameReachesProtosFieldTypesAndArrays() throws Exception {
        Map<String, Object> out = patch(dex(FOO, BAR), renameClass("p.Foo", "p.New"));
        String bar = smali("p.Bar");
        assertHas(bar, "take(Lp/New;)V", "f:Lp/New;", "[Lp/New;->clone()", "Lp/New;->foo()V");
        assertFalse(bar.contains("Lp/Foo;"), bar);
        assertFalse(out.containsKey("new_unresolved_references"), out.toString());
        assertEquals(true, Commands.validate(dir.resolve("out.dex").toString(), null, null, null).get("ok"));
    }

    @Test
    void swapFinishesAndKeepsCallsOnTheirClass() throws Exception {
        patch(dex(FOO, BAR), renameClass("p.Foo", "p.Bar"), renameClass("p.Bar", "p.Foo"));
        // the old Bar is now Foo, and calls the old Foo, now Bar
        assertHas(smali("p.Foo"), "Lp/Foo;->take(Lp/Bar;)V", "Lp/Bar;->foo()V", "Lp/Foo;->f:Lp/Bar;");
    }

    @Test
    void renameToTheSameNameFinishes() throws Exception {
        patch(dex(FOO, BAR), renameClass("p.Foo", "p.Foo"));
        assertHas(smali("p.Bar"), "Lp/Foo;->foo()V");
    }

    @Test
    void chainedRenamesMoveOneStep() throws Exception {
        patch(dex(FOO, BAR), renameClass("p.Foo", "p.Bar"), renameClass("p.Bar", "p.Baz"));
        assertHas(smali("p.Baz"), "Lp/Bar;->foo()V", "Lp/Baz;->take(Lp/Bar;)V");
    }

    @Test
    void memberOpsInASwapHitTheClassTheInputNames() throws Exception {
        patch(dex(FOO, BAR), renameClass("p.Foo", "p.Bar"), renameClass("p.Bar", "p.Foo"),
                renameMember("method", "foo", "renamed"));
        assertHas(smali("p.Foo"), "renamed()V", "Lp/Bar;->foo()V");
        assertFalse(smali("p.Bar").contains("renamed"));
    }

    @Test
    void takenNamesAreRefused() throws Exception {
        Path in = dex(FOO, BAR);
        for (Object op : List.of(renameClass("p.Foo", "p.Bar"))) {
            assertThrows(Commands.UsageException.class, () -> patch(in, op));
        }
        assertThrows(Commands.UsageException.class, () -> patch(in,
                renameClass("p.Foo", "p.X"), renameClass("p.Foo", "p.Y")));
        Path clash = dex(FOO, BAR.replace("other(I)V", "other()V"));
        assertThrows(Commands.UsageException.class, () -> patch(clash, renameMember("method", "other", "foo")));
        assertFalse(Files.exists(dir.resolve("out.dex")), "a refused patch writes nothing");
        // same name, other signature: a new overload, not a clash
        patch(dex(FOO, BAR), renameMember("method", "other", "foo"));
        assertHas(smali("p.Bar"), "foo(I)V", "foo()V");
    }

    @Test
    void validateReportsAMemberMissingFromACompleteHierarchy() throws Exception {
        Path in = dex(FOO, BAR.replace("Lp/Bar;->take(", "Lp/Bar;->gone("));
        Map<String, Object> out = Commands.validate(in.toString(), null, null, null);
        assertEquals(false, out.get("ok"), out.toString());
        assertEquals(1, out.get("reference_errors"));
        assertHas(Json.encode(out), "unresolved_method", "gone(Lp/Foo;)V");
    }

    @Test
    void validateCountsAPossiblyInheritedMemberWithoutFlaggingIt() throws Exception {
        Path in = dex(FOO, BAR.replace(".super Ljava/lang/Object;", ".super Landroid/app/Activity;")
                .replace("Lp/Bar;->take(", "Lp/Bar;->gone("));
        Map<String, Object> out = Commands.validate(in.toString(), null, null, null);
        assertEquals(true, out.get("ok"), out.toString());
        assertEquals(1, out.get("missing_in_known_class"));
        assertHas(Json.encode(out.get("missing_in_known_class_sample")), "Lp/Bar;->gone(Lp/Foo;)V");
    }

    @Test
    void aBundledStubOfAFrameworkClassIsNotFlagged() throws Exception {
        // seen in a real app: it ships an empty android.app.AppComponentFactory
        Path in = dex(FOO.replace("Lp/Foo;", "Landroid/app/Stub;"),
                BAR.replace("Lp/Foo;->foo()V", "Landroid/app/Stub;->more()V"));
        Map<String, Object> out = Commands.validate(in.toString(), null, null, null);
        assertEquals(true, out.get("ok"), out.toString());
        assertEquals(1, out.get("missing_in_known_class"));
    }

    @Test
    void patchReportsReferencesItBroke() throws Exception {
        Map<String, Object> out = patch(dex(FOO, BAR), Json.obj("op", "retarget-invoke",
                "class", "p.Bar", "name", "take", "to_class", "p.Foo"));
        assertHas(Json.encode(out.get("new_unresolved_references")), "Lp/Foo;->take(Lp/Foo;)V");
    }

    @Test
    void descriptorNamesWork() throws Exception {
        Path in = dex(FOO, BAR);
        assertEquals("p.Foo", Commands.outline(in.toString(), "Lp/Foo;", null, null).get("class"));
        patch(in, renameClass("Lp/Foo;", "Lp/New;"));
        assertHas(smali("p.Bar"), "Lp/New;->foo()V");
    }

    @Test
    void aBrokenDexIsInvalidAndSaysWhy() throws Exception {
        byte[] whole = Files.readAllBytes(dex(FOO, BAR));
        Path cut = Files.write(dir.resolve("cut.dex"), Arrays.copyOf(whole, whole.length / 2));
        for (org.junit.jupiter.api.function.Executable read : List.<org.junit.jupiter.api.function.Executable>of(
                () -> Commands.info(cut.toString(), null, true, 5, null, false),
                () -> Commands.extract(cut.toString(), dir.resolve("x").toString(), null, null, null))) {
            var e = assertThrows(DexIO.InvalidDexFile.class, read);
            assertTrue(e.getMessage().matches("(?s).*last error at api \\d+: \\S.*"), e.getMessage());
        }
    }

    @Test
    void versionComesFromTheBuild() {
        Map<String, Object> v = Main.version();
        assertTrue(String.valueOf(v.get("version")).matches("\\d+\\.\\d+\\.\\d+.*"), v.toString());
        assertEquals(0, Main.run(new String[]{"--version"}));
    }
}
