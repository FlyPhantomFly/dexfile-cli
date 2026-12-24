package io.github.flyphantomfly.dexfilecli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** What validate and patch say about references that reach nothing. */
@SuppressWarnings("unchecked")
class ReferenceReportsTest {

    private static final String FOO = """
            .class public Lp/Foo;
            .super Ljava/lang/Object;
            .method public constructor <init>()V
                .registers 1
                invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                return-void
            .end method
            .method public bar()V
                .registers 1
                return-void
            .end method
            """;
    /** Main.run calls Foo.bar; add {@link #OTHER} for a second method. */
    private static final String MAIN = """
            .class public Lp/Main;
            .super Ljava/lang/Object;
            .method public static run(Lp/Foo;)V
                .registers 1
                invoke-virtual {p0}, Lp/Foo;->bar()V
                return-void
            .end method
            """;
    private static final String OTHER = """
            .method public static other()V
                .registers 0
                %s
                return-void
            .end method
            """;

    @TempDir
    Path dir;

    private String dex(String name, String... classes) throws Exception {
        return Files.write(dir.resolve(name + ".dex"), ApkReadsTest.bytes(classes)).toString();
    }

    private Map<String, Object> patch(String in, Object... ops) throws Exception {
        Path file = Files.writeString(dir.resolve("ops.json"), Json.encode(Arrays.asList(ops)));
        return PatchCommand.patch(in, file.toString(), dir.resolve("out.dex").toString(), null, null, false, false);
    }

    private static Map<String, Object> body(String cls, String method, String smali) {
        return Json.obj("op", "replace-method-body", "class", cls, "method", method, "smali", smali);
    }

    private static void assertHas(String text, String... wanted) {
        for (String w : wanted) {
            assertTrue(text.contains(w), w + " missing from:\n" + text);
        }
    }

    @Test
    void objectsMethodsCountOnlyWithTheirOwnDescriptor() throws Exception {
        String in = dex("refs", FOO, """
                .class public Lp/Bare;
                .super Ljava/lang/Object;
                """, """
                .class public Lp/Main;
                .super Ljava/lang/Object;
                .method public static run(Lp/Foo;)V
                    .registers 3
                    const/4 v0, 0x1
                    invoke-virtual {p0, v0}, Lp/Foo;->toString(I)Ljava/lang/String;
                    const-string v1, "x"
                    invoke-virtual {p0, v1}, Lp/Foo;->wait(Ljava/lang/String;)V
                    new-instance v1, Lp/Foo;
                    invoke-direct {v1, v0}, Lp/Foo;-><init>(I)V
                    invoke-virtual {p0}, Lp/Foo;->hashCode()I
                    new-instance v1, Lp/Bare;
                    invoke-direct {v1}, Lp/Bare;-><init>()V
                    return-void
                .end method
                """);
        Map<String, Object> out = Commands.validate(in, null, null, null);
        // java.lang.Object has toString() and wait(J), not these: ART throws NoSuchMethodError on each
        assertEquals(3, out.get("reference_errors"), out.toString());
        String issues = Json.encode(out.get("issues"));
        assertHas(issues, "Lp/Foo;->toString(I)Ljava/lang/String;", "Lp/Foo;->wait(Ljava/lang/String;)V",
                "Lp/Foo;-><init>(I)V");
        // hashCode()I is Object's; ART looks a constructor up through the superclasses
        // (Bare.<init>()V runs Object's on an Android 16 emulator), so neither is an error
        assertFalse(issues.contains("hashCode") || issues.contains("Bare"), issues);

        // patch's report uses the same lookup
        Map<String, Object> patched = patch(dex("clean", FOO, MAIN + OTHER.formatted("nop")), body("p.Main", "other",
                ".registers 2\nnew-instance v0, Lp/Foo;\ninvoke-direct {v0}, Lp/Foo;-><init>()V\nconst/4 v1, 0x1\n"
                        + "invoke-virtual {v0, v1}, Lp/Foo;->toString(I)Ljava/lang/String;\nreturn-void"));
        assertHas(Json.encode(patched.get("new_unresolved_references")), "Lp/Foo;->toString(I)Ljava/lang/String;");
    }
}
