package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.ReadOptions;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.smali.SmaliIO;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/** Override families, the new ops, dry runs, and patching a whole APK or container. */
@SuppressWarnings("unchecked")
class PatchFeaturesTest {

    private static final String IFACE = """
            .class public interface abstract Lp/I;
            .super Ljava/lang/Object;
            .method public abstract check()Z
            .end method
            """;
    private static final String BASE = """
            .class public Lp/Base;
            .super Ljava/lang/Object;
            .implements Lp/I;
            .field public count:I
            .method public check()Z
                .registers 2
                const/4 v0, 0x0
                return v0
            .end method
            .method public other()Z
                .registers 2
                const/4 v0, 0x0
                return v0
            .end method
            .method public toString()Ljava/lang/String;
                .registers 2
                const-string v0, "base"
                return-object v0
            .end method
            """;
    private static final String CHILD = """
            .class public Lp/Child;
            .super Lp/Base;
            .field public static final NAME:Ljava/lang/String; = "base"
            .method public check()Z
                .registers 2
                const/4 v0, 0x1
                return v0
            .end method
            .method public static use(Lp/Child;Lp/I;)V
                .registers 3
                invoke-virtual {p0}, Lp/Child;->check()Z
                invoke-virtual {p0}, Lp/Child;->other()Z
                invoke-interface {p1}, Lp/I;->check()Z
                iget v0, p0, Lp/Child;->count:I
                return-void
            .end method
            """;
    private static final String UNRELATED = """
            .class public Lp/Z;
            .super Ljava/lang/Object;
            .method public check()Z
                .registers 2
                const/4 v0, 0x0
                return v0
            .end method
            .method public static native lib(I)I
            .end method
            """;

    @TempDir
    Path dir;

    private String dex() throws Exception {
        return Files.write(dir.resolve("in.dex"), ApkReadsTest.bytes(IFACE, BASE, CHILD, UNRELATED)).toString();
    }

    private Map<String, Object> patchFile(String in, String out, boolean dry, Object... ops) throws Exception {
        Path file = Files.writeString(dir.resolve("ops.json"), Json.encode(Arrays.asList(ops)));
        return PatchCommand.patch(in, file.toString(), dir.resolve(out).toString(), null, null, false, dry);
    }

    private Map<String, Object> patch(Object... ops) throws Exception {
        return patchFile(dex(), "out.dex", false, ops);
    }

    private String refused(Object... ops) {
        String message = assertThrows(Commands.UsageException.class, () -> patch(ops)).getMessage();
        assertFalse(Files.exists(dir.resolve("out.dex")));
        return message;
    }

    private String smali(String cls) throws Exception {
        Dex dex = DexIO.read(Files.readAllBytes(dir.resolve("out.dex")));
        return dex.getClasses().stream().filter(c -> c.getType().getName().equals(cls))
                .map(SmaliIO::printClass).findFirst().orElseThrow();
    }

    private static Map<String, Object> rename(String target, String cls, String name, String to) {
        return Json.obj("op", "rename", "target", target, "class", cls, "name", name, "new_name", to);
    }

    private static Map<String, Object> constant(String cls, String method, Object value) {
        return Json.obj("op", "return-constant", "class", cls, "method", method, "value", value);
    }

    private static Map<String, Object> op(Map<String, Object> out, int i) {
        return ((List<Map<String, Object>>) out.get("ops")).get(i);
    }

    private static void assertHas(String text, String... wanted) {
        for (String w : wanted) {
            assertTrue(text.contains(w), w + " missing from:\n" + text);
        }
    }

    private void assertValid() {
        Map<String, Object> v = Commands.validate(dir.resolve("out.dex").toString(), null, null, null);
        assertEquals(true, v.get("ok"), v.toString());
    }

    @Test
    void aVirtualRenameTakesTheWholeOverrideFamily() throws Exception {
        Map<String, Object> out = patch(rename("method", "p.Base", "check", "verify"));
        assertHas(smali("p.I"), "verify()Z");
        assertHas(smali("p.Base"), "verify()Z");
        assertHas(smali("p.Child"), "Lp/Child;->verify()Z", "Lp/I;->verify()Z", "public verify()Z");
        assertHas(smali("p.Z"), "check()Z"); // same name, unrelated class
        assertEquals(java.util.Set.of("p.I->check()Z", "p.Child->check()Z"),
                java.util.Set.copyOf((List<String>) op(out, 0).get("also_renamed")));
        assertFalse(op(out, 0).containsKey("outside_hierarchy"), out.toString());
        assertValid();
    }

    @Test
    void referencesThroughASubclassFollowAnInheritedMember() throws Exception {
        patch(rename("method", "p.Base", "other", "another"), rename("field", "p.Base", "count", "total"));
        assertHas(smali("p.Child"), "Lp/Child;->another()Z", "Lp/Child;->total:I");
        assertValid();
    }

    @Test
    void swappingTwoVirtualNamesIsAllowed() throws Exception {
        patch(rename("method", "p.Base", "check", "other"), rename("method", "p.Base", "other", "check"));
        assertHas(smali("p.Child"), "Lp/I;->other()Z", "Lp/Child;->check()Z");
        assertValid();
    }

    @Test
    void renamesThatWouldBreakOverridesAreRefused() {
        assertHas(refused(rename("method", "p.Base", "toString", "x")), "java.lang.Object");
        assertHas(refused(rename("method", "p.Child", "check", "other")), "other()Z");
    }

    private String dexOf(String name, String... classes) throws Exception {
        return Files.write(dir.resolve(name + ".dex"), ApkReadsTest.bytes(classes)).toString();
    }

    private String refusedOn(String in, Object... ops) {
        String message = assertThrows(Commands.UsageException.class,
                () -> patchFile(in, "out.dex", false, ops)).getMessage();
        assertFalse(Files.exists(dir.resolve("out.dex")));
        return message;
    }

    @Test
    void aRenameMayNotJoinAMethodToAnInterfaceASubclassAdds() throws Exception {
        String iface = """
                .class public interface abstract Lp/J;
                .super Ljava/lang/Object;
                .method public abstract %s()I
                .end method
                """;
        String cls = """
                .class public Lp/A;
                .super Ljava/lang/Object;
                .method public %s()I
                    .registers 2
                    const/4 v0, 0x1
                    return v0
                .end method
                """;
        String sub = """
                .class public abstract Lp/B;
                .super Lp/A;
                .implements Lp/J;
                """;
        // B extends A implements J: once A's method takes J's name, it implements J for every B
        String toIface = dexOf("join", iface.formatted("x"), cls.formatted("m"), sub);
        assertHas(refusedOn(toIface, rename("method", "p.A", "m", "x")), "share a slot with p.J->x()I");
        // and the other way: J's method onto the name A has
        String toClass = dexOf("join2", iface.formatted("y"), cls.formatted("x"), sub);
        assertHas(refusedOn(toClass, rename("method", "p.J", "y", "x")), "share a slot with p.A->x()I");
    }

    @Test
    void aRenameOntoAnObjectMethodIsRefused() throws Exception {
        String in = dexOf("obj", """
                .class public Lp/H;
                .super Ljava/lang/Object;
                .method public m()I
                    .registers 2
                    const/16 v0, 0x2a
                    return v0
                .end method
                .method public n()V
                    .registers 1
                    return-void
                .end method
                """);
        // the framework would call it as hashCode; Object's notify is final, so ART would refuse the class
        assertHas(refusedOn(in, rename("method", "p.H", "m", "hashCode")), "java.lang.Object->hashCode()I");
        assertHas(refusedOn(in, rename("method", "p.H", "n", "notify")), "java.lang.Object->notify()V");
    }

    @Test
    void aRenameMayNotMoveAReferenceToAnotherMember() throws Exception {
        String parent = """
                .class public Lp/A;
                .super Ljava/lang/Object;
                .field public %s:I
                .method public static s()I
                    .registers 1
                    const/4 v0, 0x1
                    return v0
                .end method
                """;
        String child = """
                .class public Lp/B;
                .super Lp/A;
                .field public %s:I
                .method public static t()I
                    .registers 1
                    const/4 v0, 0x2
                    return v0
                .end method
                .method public static use(Lp/B;)I
                    .registers 2
                    iget v0, p0, Lp/B;->%s:I
                    invoke-static {}, Lp/B;->s()I
                    return v0
                .end method
                """;
        // B.f to g: B's own field takes over Lp/B;->g:I, which read A.g
        String capture = dexOf("capture", parent.formatted("g"), child.formatted("f", "g"));
        assertHas(refusedOn(capture, rename("field", "p.B", "f", "g")),
                "Lp/B;->g:I reach p.B->f:I (renamed g) instead of p.A->g:I");
        // A.f to g: Lp/B;->f:I follows the rename to Lp/B;->g:I, which B's own g answers
        String shadow = dexOf("shadow", parent.formatted("f"), child.formatted("g", "f"));
        assertHas(refusedOn(shadow, rename("field", "p.A", "f", "g")),
                "Lp/B;->f:I reach p.B->g:I instead of p.A->f:I (renamed g)");
        // static B.t to s: invoke-static Lp/B;->s()I called A.s
        assertHas(refusedOn(capture, rename("method", "p.B", "t", "s")),
                "Lp/B;->s()I reach p.B->t()I (renamed s) instead of p.A->s()I");
    }

    @Test
    void aRenameNoReferenceNoticesIsAllowed() throws Exception {
        // A's private g is reached only through A; B.f may take the name
        String in = dexOf("quiet", """
                .class public Lp/A;
                .super Ljava/lang/Object;
                .field private g:I
                .method public get()I
                    .registers 2
                    iget v0, p0, Lp/A;->g:I
                    return v0
                .end method
                """, """
                .class public Lp/B;
                .super Lp/A;
                .field public f:I
                .method public static use(Lp/B;)I
                    .registers 2
                    iget v0, p0, Lp/B;->f:I
                    return v0
                .end method
                """);
        patchFile(in, "out.dex", false, rename("field", "p.B", "f", "g"));
        assertHas(smali("p.B"), "Lp/B;->g:I");
        assertValid();
        // a name freed in the same pass: A.g becomes h, so B.f may become g
        patchFile(in, "out.dex", false, rename("field", "p.A", "g", "h"), rename("field", "p.B", "f", "g"));
        assertHas(smali("p.A"), "Lp/A;->h:I");
        assertHas(smali("p.B"), "Lp/B;->g:I");
        assertValid();
    }

    @Test
    void aStaticMethodsBodyNumbersItsParametersFromP0() throws Exception {
        String in = dexOf("static", """
                .class public Lp/S;
                .super Ljava/lang/Object;
                .method public static run(Lp/S;)V
                    .registers 1
                    return-void
                .end method
                .method public bar()V
                    .registers 1
                    return-void
                .end method
                """);
        String body = ".locals 0\ninvoke-virtual {p0}, Lp/S;->bar()V\nreturn-void";
        for (String smali : List.of(body, ".method public static run(Lp/S;)V\n" + body + "\n.end method")) {
            patchFile(in, "out.dex", false, Json.obj("op", "replace-method-body", "class", "p.S",
                    "method", "run", "smali", smali));
            assertHas(smali("p.S"), ".registers 1", "invoke-virtual {p0}, Lp/S;->bar()V");
            assertValid();
        }
    }

    private static final String NAMED = """
            .class public Lp/H;
            .super Ljava/lang/Object;
            .field public f:I
            .method public m()V
                .registers 1
                return-void
            .end method
            .method public n(I)V
                .registers 2
                return-void
            .end method
            .method public static s()V
                .registers 0
                return-void
            .end method
            """;

    private String dexAt(String name, DexVersion version, String... classes) throws Exception {
        WriteOptions opts = WriteOptions.defaultOptions().withDexVersion(version).withTargetApi(version.getMinApi());
        return Files.write(dir.resolve(name + ".dex"),
                DexIO.write(opts, Dex.of(Stream.of(classes).map(SmaliIO::parseClass).toList()))).toString();
    }

    private static Map<String, Object> classRename(String cls, String to) {
        return Json.obj("op", "rename", "target", "class", "class", cls, "new_name", to);
    }

    /** The output, read at an API that takes every version dexAt writes. */
    private Dex out() throws Exception {
        return DexIO.read(ReadOptions.defaultOptions().withTargetApi(35), Files.readAllBytes(dir.resolve("out.dex")), 0, 0);
    }

    /** Each class of the output, and its fields and methods, by name. */
    private List<String> namesOut() throws Exception {
        return out().getClasses().stream().flatMap(c -> Stream.concat(Stream.of("class " + c.getType().getName()),
                Stream.concat(c.getFields().stream().map(f -> "field " + f.getName()),
                        c.getMethods().stream().map(m -> "method " + m.getName())))).toList();
    }

    @Test
    void aNewNameTheDexFormatDoesNotAllowIsRefused() throws Exception {
        String in = dexAt("names", DexVersion.DEX039, NAMED);
        // ART will not open a dex with such a name ("Invalid method name: 'a;b'")
        assertEquals("rename new_name \"a;b\" has ';', which no dex name may have",
                refusedOn(in, rename("method", "p.H", "m", "a;b")));
        assertHas(refusedOn(in, rename("method", "p.H", "m", "a/b")), "has '/'");
        assertHas(refusedOn(in, rename("method", "p.H", "m", "a.b")), "has '.'");
        assertEquals("rename new_name \"\" is empty", refusedOn(in, rename("method", "p.H", "m", "")));
        assertHas(refusedOn(in, rename("method", "p.H", "m", "x\u0001")), "has U+0001");
        // a lone surrogate reaches the op only as a JSON escape: UTF-8 cannot carry it
        Path ops = Files.writeString(dir.resolve("ops.json"),
                "[{\"op\":\"rename\",\"target\":\"method\",\"class\":\"p.H\",\"name\":\"m\",\"new_name\":\"a\\ud800b\"}]");
        assertHas(assertThrows(Commands.UsageException.class, () -> PatchCommand.patch(in, ops.toString(),
                dir.resolve("out.dex").toString(), null, null, false, false)).getMessage(), "has U+D800");
        assertHas(refusedOn(in, rename("field", "p.H", "f", "a;b")), "has ';'");
        assertHas(refusedOn(in, rename("field", "p.H", "f", "<>")), "has '<'");
        // a class name is simple names joined by '.' or '/' (the library threw some of these, exit 1)
        assertHas(refusedOn(in, classRename("p.H", "p.a;b")), "has ';'");
        assertEquals("rename new_name \"p..Bar\" has an empty package or class name part",
                refusedOn(in, classRename("p.H", "p..Bar")));
        assertEquals("rename new_name \"\" is empty", refusedOn(in, classRename("p.H", "")));
        assertHas(refusedOn(in, classRename("p.H", "p.<init>")), "has '<'");
        assertHas(refusedOn(in, classRename("p.H", "p.Bar[]")), "has '['");
    }

    @Test
    void aMethodMayNotBeRenamedIntoAngleBrackets() throws Exception {
        String in = dexAt("names", DexVersion.DEX039, NAMED);
        String kept = "is in angle brackets, which are kept for constructors and class initializers";
        // ART will not open the dex for <init> or <x>, and runs a method named <clinit> as the class initializer
        assertEquals("rename new_name \"<init>\" " + kept, refusedOn(in, rename("method", "p.H", "n", "<init>")));
        assertHas(refusedOn(in, rename("method", "p.H", "s", "<clinit>")), kept);
        assertHas(refusedOn(in, rename("method", "p.H", "m", "<x>")), kept);
        // the reason, not the Object check's, which named java.lang.Object-><init>()V
        assertHas(refusedOn(in, rename("method", "p.H", "m", "<init>")), kept);
    }

    @Test
    void aSpaceInANewNameNeedsDex040() throws Exception {
        String old = dexAt("dex039", DexVersion.DEX039, NAMED);
        assertEquals("rename new_name \"a b\" has a space, which a dex name may have only from version 040 on"
                + " (the output is DEX039)", refusedOn(old, rename("method", "p.H", "m", "a b")));
        assertHas(refusedOn(old, rename("field", "p.H", "f", "a\u00a0b")), "has U+00A0", "(the output is DEX039)");
        assertHas(refusedOn(old, classRename("p.H", "p.Ba r")), "has a space");
        String now = dexAt("dex040", DexVersion.DEX040, NAMED);
        patchFile(now, "out.dex", false, rename("method", "p.H", "m", "a b"),
                rename("field", "p.H", "f", "a\u00a0b"), classRename("p.H", "p.Ba r"));
        List<String> names = namesOut();
        assertTrue(names.containsAll(List.of("class p.Ba r", "field a\u00a0b", "method a b")), names.toString());
        assertValid();
    }

    @Test
    void aNewNameTheFormatAllowsIsKept() throws Exception {
        String in = dexAt("names", DexVersion.DEX039, NAMED);
        // most non-ASCII code points are name characters, also outside the BMP; a field may be named in angle brackets
        String wide = "\u540d\ud835\udd1e-\u00e9$_1";
        patchFile(in, "out.dex", false, rename("method", "p.H", "m", wide), rename("field", "p.H", "f", "<init>"));
        List<String> names = namesOut();
        assertTrue(names.containsAll(List.of("method " + wide, "field <init>")), names.toString());
        assertValid();
    }

    @Test
    void aClassMayTakeAPrimitivesName() throws Exception {
        String in = dexAt("names", DexVersion.DEX039, NAMED);
        // Lint; is a class like any other; TypeId.ofName("int") is the primitive, which the library refused (exit 1)
        patchFile(in, "out.dex", false, classRename("p.H", "int"));
        assertEquals("class int", namesOut().get(0));
        assertValid();
    }

    @Test
    void aClassNameInSlashFormMeetsTheTakenNameCheck() throws Exception {
        String in = dexAt("two", DexVersion.DEX039, NAMED, ".class public Lp/Foo;\n.super Ljava/lang/Object;\n");
        // p/Foo slipped past it and wrote p.Foo twice
        assertEquals("rename would give two classes the name 'p.Foo': 'p.H' and 'p.Foo'",
                refusedOn(in, classRename("p.H", "p/Foo")));
        patchFile(in, "out.dex", false, classRename("p.H", "p/q/Bar"));
        assertTrue(namesOut().contains("class p.q.Bar"), namesOut().toString());
        assertValid();
    }

    private static final String CALLER = """
            .class public Lp/C;
            .super Ljava/lang/Object;
            .method public static run()V
                .registers 0
                invoke-static {}, Lp/H;->s()V
                return-void
            .end method
            """;

    private static Map<String, Object> retarget(String to) {
        return Json.obj("op", "retarget-invoke", "class", "p.H", "name", "s", "to_class", to);
    }

    /** The output's class *cls* as smali. */
    private String smaliOut(String cls) throws Exception {
        return out().getClasses().stream().filter(c -> c.getType().getName().equals(cls))
                .map(SmaliIO::printClass).findFirst().orElseThrow();
    }

    @Test
    void aToClassTheDexFormatDoesNotAllowIsRefused() throws Exception {
        String in = dexAt("calls", DexVersion.DEX039, NAMED, CALLER);
        // the call's class goes into the dex, and ART will not open one naming Lp/<Z>; ("Invalid type descriptor")
        assertEquals("retarget-invoke to_class \"p.<Z>\" has '<', which no dex name may have",
                refusedOn(in, retarget("p.<Z>")));
        assertHas(refusedOn(in, retarget("p.Z\u0001")), "has U+0001");
        assertHas(refusedOn(in, retarget("p.Z z")), "has a space", "(the output is DEX039)");
        // the library threw these (exit 1)
        assertEquals("retarget-invoke to_class \"\" is empty", refusedOn(in, retarget("")));
        assertHas(refusedOn(in, retarget("p..Z")), "has an empty package or class name part");
        assertHas(refusedOn(in, retarget("p.a;b")), "has ';'");
        // an array type was written as the call's class, and an array has no static methods (NoSuchMethodError)
        assertHas(refusedOn(in, retarget("p.Z[]")), "has '['");
    }

    @Test
    void aToClassMayTakeAPrimitivesName() throws Exception {
        String in = dexAt("int", DexVersion.DEX039, NAMED, CALLER, """
                .class public Lint;
                .super Ljava/lang/Object;
                .method public static s()V
                    .registers 0
                    return-void
                .end method
                """);
        // TypeId.ofName("int") is the primitive, which the library refused as a call's class (exit 1)
        Map<String, Object> out = patchFile(in, "out.dex", false, retarget("int"));
        assertEquals(1, op(out, 0).get("matched"));
        assertHas(smaliOut("p.C"), "invoke-static {}, Lint;->s()V");
        assertValid();
    }

    @Test
    void aToClassTheFormatAllowsIsKept() throws Exception {
        // the slash and descriptor forms name the class as they do elsewhere, and from 040 on a space is a name character
        String in = dexAt("dex040", DexVersion.DEX040, NAMED, CALLER);
        for (String to : List.of("p/q/Z", "Lp/q/Z;")) {
            patchFile(in, "out.dex", false, retarget(to));
            assertHas(smaliOut("p.C"), "invoke-static {}, Lp/q/Z;->s()V");
        }
        patchFile(in, "out.dex", false, retarget("p.Z z"));
        assertHas(smaliOut("p.C"), "invoke-static {}, Lp/`Z z`;->s()V"); // smali quotes a name with a space
    }

    @Test
    void aFrameworkParentIsReported() throws Exception {
        String cls = """
                .class public Lp/A;
                .super Landroid/app/Activity;
                .method public onPause()V
                    .registers 1
                    return-void
                .end method
                """;
        String in = Files.write(dir.resolve("a.dex"), ApkReadsTest.bytes(cls)).toString();
        Map<String, Object> out = patchFile(in, "out.dex", false, rename("method", "p.A", "onPause", "x"));
        assertEquals(List.of("android.app.Activity"), op(out, 0).get("outside_hierarchy"));
    }

    @Test
    void stringReplacementReachesStaticValues() throws Exception {
        Map<String, Object> out = patch(Json.obj("op", "replace-const-string", "old", "base", "new", "top"));
        assertHas(smali("p.Child"), "\"top\"");
        assertHas(smali("p.Base"), "\"top\"");
        assertEquals(2, op(out, 0).get("matched"));
        assertEquals(Map.of("code", 1, "static_values", 1), op(out, 0).get("matched_in"));
    }

    @Test
    void annotationStringsNeedTheFlag() throws Exception {
        String cls = """
                .class public Lp/N;
                .super Ljava/lang/Object;
                .annotation runtime Lp/Tag;
                    value = "secret"
                .end annotation
                """;
        String in = Files.write(dir.resolve("n.dex"), ApkReadsTest.bytes(cls)).toString();
        Map<String, Object> op = Json.obj("op", "replace-const-string", "old", "secret", "new", "x");
        assertEquals(0, op(patchFile(in, "out.dex", false, op), 0).get("matched"));
        op.put("annotations", true);
        assertEquals(Map.of("annotations", 1), op(patchFile(in, "out.dex", false, op), 0).get("matched_in"));
    }

    @Test
    void returnConstantForEveryKind() throws Exception {
        String kinds = """
                .class public abstract Lp/K;
                .super Ljava/lang/Object;
                .method public static z()Z
                    .registers 1
                    const/4 v0, 0x0
                    return v0
                .end method
                .method public static native j(IJ)J
                .end method
                .method public native d(D)D
                .end method
                .method public static native f()F
                .end method
                .method public static native s()Ljava/lang/String;
                .end method
                .method public static native o()Lp/K;
                .end method
                .method public static native v()V
                .end method
                .method public abstract a()I
                .end method
                """;
        String in = Files.write(dir.resolve("k.dex"), ApkReadsTest.bytes(kinds)).toString();
        patchFile(in, "out.dex", false, constant("p.K", "z", true), constant("p.K", "j", 5_000_000_000L),
                constant("p.K", "d", 1.5), constant("p.K", "f", 2), constant("p.K", "s", "hi"),
                constant("p.K", "o", null), Json.obj("op", "return-constant", "class", "p.K", "method", "v"));
        String text = smali("p.K");
        assertFalse(text.contains("native"), text);
        assertHas(text, "\"hi\"", "0x12a05f200", "return-wide", "return-void", "return-object");
        assertValid();
        for (Object[] bad : new Object[][]{{"z", 1L}, {"j", 1.5}, {"o", "text"}, {"v", 1L}, {"a", 1L}}) {
            assertThrows(Commands.UsageException.class,
                    () -> patchFile(in, "bad.dex", false, constant("p.K", (String) bad[0], bad[1])), (String) bad[0]);
        }
        assertFalse(Files.exists(dir.resolve("bad.dex")));
    }

    @Test
    void classesAndMethodsAreAddedAndDeleted() throws Exception {
        String extra = """
                .class public Lp/AExtra;
                .super Lp/Base;
                """;
        String method = """
                .method public static hook()V
                    .registers 0
                    return-void
                .end method
                """;
        Map<String, Object> out = patch(Json.obj("op", "add-class", "smali", extra),
                Json.obj("op", "add-method", "class", "p.Z", "smali", method),
                Json.obj("op", "delete-class", "class", "p.Child"));
        assertHas(smali("p.AExtra"), "Lp/Base;");
        assertHas(smali("p.Z"), "hook()V", "check()Z");
        assertThrows(java.util.NoSuchElementException.class, () -> smali("p.Child"));
        for (int i = 0; i < 3; i++) {
            assertEquals(1, op(out, i).get("matched"));
        }
        assertValid();
        // a superclass must come before its subclasses in the class list, or ART rejects the dex
        List<String> order = DexIO.read(Files.readAllBytes(dir.resolve("out.dex"))).getClasses().stream()
                .map(c -> c.getType().getName()).toList();
        assertTrue(order.indexOf("p.Base") < order.indexOf("p.AExtra"), order.toString());
    }

    @Test
    void addsOntoTakenNamesAreRefused() {
        assertHas(refused(Json.obj("op", "add-class", "smali", UNRELATED)), "p.Z");
        assertHas(refused(Json.obj("op", "add-method", "class", "p.Z", "smali",
                ".method public check()Z\n.registers 2\nconst/4 v0, 0x1\nreturn v0\n.end method")), "check()Z");
        assertHas(refused(Json.obj("op", "add-class", "smali", "nonsense")), "parse failed");
    }

    @Test
    void aDescriptorPicksTheOverload() throws Exception {
        String in = ApkReadsTest.zip(dir.resolve("d.apk"), "classes.dex", ApkReadsTest.bytes(IFACE, BASE, CHILD));
        Map<String, Object> flip = Json.obj("op", "flip-flags", "class", "p.Base", "method", "other",
                "set", List.of("FINAL"), "descriptor", "()Z");
        assertEquals(1, op(patchFile(in, "outdir", false, flip), 0).get("matched"));
        flip.put("descriptor", "(I)Z");
        assertEquals(0, op(patchFile(in, "outdir", false, flip), 0).get("matched"));
    }

    @Test
    void aDryRunReportsAndWritesNothing() throws Exception {
        Map<String, Object> out = patchFile(dex(), "out.dex", true, rename("method", "p.Base", "check", "verify"));
        assertEquals(true, out.get("dry_run"));
        assertHas(op(out, 0).get("affected").toString(), "p.Child->use(Lp/Child;Lp/I;)V", "p.I->check()Z");
        assertFalse(Files.exists(dir.resolve("out.dex")));
        assertThrows(Commands.UsageException.class,
                () -> patchFile(dex(), "out.dex", true, rename("method", "p.Base", "toString", "x")));
    }

    @Test
    void anApkPatchWritesOnlyTheChangedDexes() throws Exception {
        String apk = ApkReadsTest.zip(dir.resolve("app.apk"), "classes.dex", ApkReadsTest.bytes(IFACE, BASE),
                "classes2.dex", ApkReadsTest.bytes(CHILD), "classes3.dex", ApkReadsTest.bytes(UNRELATED));
        byte[] before = Files.readAllBytes(Path.of(apk));
        Map<String, Object> out = patchFile(apk, "dexes", false, rename("method", "p.I", "check", "verify"));
        List<Map<String, Object>> changed = (List<Map<String, Object>>) out.get("changed");
        assertEquals(List.of("classes.dex", "classes2.dex"), changed.stream().map(c -> c.get("dex")).toList());
        assertFalse(Files.exists(dir.resolve("dexes/classes3.dex")));
        assertArrayEquals(before, Files.readAllBytes(Path.of(apk)));
        assertFalse(out.containsKey("new_unresolved_references"), out.toString());
        Map<String, Object> add = Json.obj("op", "add-class", "smali", ".class public Lp/New;\n"
                + ".super Ljava/lang/Object;\n", "dex", "classes3.dex");
        changed = (List<Map<String, Object>>) patchFile(apk, "added", false, add).get("changed");
        assertEquals(List.of("classes3.dex"), changed.stream().map(c -> c.get("dex")).toList());
        add.put("dex", "classes9.dex");
        assertThrows(Commands.UsageException.class, () -> patchFile(apk, "added", false, add));
    }

    @Test
    void aContainerKeepsItsParts() throws Exception {
        String in = Files.write(dir.resolve("c.dex"), ApkReadsTest.container(API_PART, USER_PART)).toString();
        patchFile(in, "out.dex", false, rename("method", "p.Api", "get", "fetch"));
        List<ReadResultView> parts = DexInput.readParts(Files.readAllBytes(dir.resolve("out.dex")), null, null, true)
                .stream().map(rr -> new ReadResultView(rr.version().name(), rr.cache().getClasses().size())).toList();
        assertEquals(List.of(new ReadResultView("DEX041", 1), new ReadResultView("DEX041", 1)), parts);
        assertEquals(1, XrefsCommand.xrefs(dir.resolve("out.dex").toString(),
                XrefsCommand.query("p.Api", "fetch", null, "(I)V", null), 5, null, null).get("total"));
    }

    private static final String API_PART = ApkReadsTest.API;
    private static final String USER_PART = ApkReadsTest.USER;

    private record ReadResultView(String version, int classes) {
    }
}
