package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.smali.SmaliIO;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/** Reading a whole APK or container: the loader, disassemble, xrefs, strings, methods, outline and validate. */
@SuppressWarnings("unchecked")
class ApkReadsTest {

    static final String API = """
            .class public Lp/Api;
            .super Ljava/lang/Object;
            .field public static final URL:Ljava/lang/String; = "https://a.example/key"
            .field public static hits:I
            .method public static get(I)V
                .registers 1
                return-void
            .end method
            .method public static get(J)V
                .registers 2
                return-void
            .end method
            .method public static native raw([B)I
            .end method
            """;
    static final String USER = """
            .class public Lp/User;
            .super Ljava/lang/Object;
            .method public static run()V
                .registers 3
                const-string v0, "https://b.example/key"
                const-string v0, "plain"
                const/4 v0, 0x1
                invoke-static {v0}, Lp/Api;->get(I)V
                sput v0, Lp/Api;->hits:I
                const-class v1, [Lp/Api;
                const-string v1, "tag"
                invoke-static {v1, v1}, Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I
                return-void
            .end method
            """;

    @TempDir
    Path dir;

    static byte[] bytes(String... smali) {
        return DexIO.write(Dex.of(Stream.of(smali).map(SmaliIO::parseClass).toList()));
    }

    /** name, bytes, name, bytes, … */
    static String zip(Path out, Object... entries) throws Exception {
        try (OutputStream file = Files.newOutputStream(out); ZipOutputStream zip = new ZipOutputStream(file)) {
            for (int i = 0; i < entries.length; i += 2) {
                zip.putNextEntry(new ZipEntry((String) entries[i]));
                zip.write((byte[]) entries[i + 1]);
                zip.closeEntry();
            }
        }
        return out.toString();
    }

    private String apk() throws Exception {
        // out of order, with a dex that is not a root classesN.dex
        return zip(dir.resolve("app.apk"), "classes2.dex", bytes(USER), "assets/classes3.dex", bytes(API),
                "classes.dex", bytes(API));
    }

    static byte[] container(String... smali) {
        Dex[] parts = Stream.of(smali).map(s -> Dex.of(List.of(SmaliIO.parseClass(s)))).toArray(Dex[]::new);
        return DexIO.writeDexContainer(WriteOptions.defaultOptions().withTargetApi(35).withDexVersion(DexVersion.DEX041), parts);
    }

    private static List<Map<String, Object>> rows(Map<String, Object> out, String key) {
        return (List<Map<String, Object>>) out.get(key);
    }

    private static Map<String, Object> xrefs(String in, String cls, String method, String field, String desc,
                                             String string, int limit) {
        return XrefsCommand.xrefs(in, XrefsCommand.query(cls, method, field, desc, string), limit, null, null);
    }

    @Test
    void outlineFindsAClassInAnyDexOfAnApkOrContainer() throws Exception {
        assertEquals("classes2.dex", Commands.outline(apk(), "p.User", null, null).get("dex"));
        Path c = Files.write(dir.resolve("c.dex"), container(API, USER));
        assertEquals("part1", Commands.outline(c.toString(), "Lp/User;", null, null).get("dex"));
        Path flat = Files.write(dir.resolve("flat.dex"), bytes(API));
        assertFalse(Commands.outline(flat.toString(), "p.Api", null, null).containsKey("dex"));
        assertThrows(Commands.UsageException.class, () -> Commands.outline(apk(), "p.Missing", null, null));
    }

    @Test
    void validateTakesAllDexesAsOneClasspath() throws Exception {
        Map<String, Object> ok = Commands.validate(apk(), null, null, null);
        assertEquals(true, ok.get("ok"), ok.toString());
        assertEquals(2, ok.get("dex_count"));
        String broken = zip(dir.resolve("b.apk"), "classes.dex", bytes(API.replace("get(I)V", "gone(I)V")),
                "classes2.dex", bytes(USER));
        Map<String, Object> bad = Commands.validate(broken, null, null, null);
        assertEquals(false, bad.get("ok"));
        assertTrue(bad.toString().contains("get(I)V"), bad.toString());
    }

    @Test
    void aZipWithoutDexesAndABrokenEntryAreNamed() throws Exception {
        String none = zip(dir.resolve("n.zip"), "a.txt", new byte[3]);
        assertThrows(DexIO.NotADexFile.class, () -> Commands.outline(none, "p.Api", null, null));
        byte[] cut = Arrays.copyOf(bytes(API), 120);
        String half = zip(dir.resolve("h.apk"), "classes.dex", cut, "classes2.dex", bytes(USER));
        Map<String, Object> out = xrefs(half, null, null, null, null, "tag", 10);
        assertEquals(1, out.get("total"));
        assertEquals("classes.dex", rows(out, "skipped").get(0).get("name"));
        assertTrue(assertThrows(DexIO.InvalidDexFile.class, () -> Commands.validate(half, null, null, null))
                .getMessage().startsWith("classes.dex: "));
    }

    @Test
    void disassembledClassAssemblesBackToTheSameSmali() throws Exception {
        Map<String, Object> out = DisassembleCommand.disassemble(apk(), "p.User", null, null, null, null, null);
        String smali = (String) out.get("smali");
        assertEquals("classes2.dex", out.get("dex"));
        assertEquals(smali, SmaliIO.printClass(SmaliIO.parseClass(smali)));
        assertTrue(smali.contains("Lp/Api;->get(I)V"), smali);
    }

    @Test
    void disassembleSelectsAMethodAndAnOverload() throws Exception {
        String apk = apk();
        assertEquals(List.of("get(I)V", "get(J)V"),
                DisassembleCommand.disassemble(apk, "p.Api", "get", null, null, null, null).get("methods"));
        Path file = dir.resolve("m.smali");
        Map<String, Object> one = DisassembleCommand.disassemble(apk, "p.Api", "get", "(J)V", file.toString(),
                null, null);
        assertFalse(one.containsKey("smali"));
        assertEquals("get(J)V", CodeWalk.signature(SmaliIO.parseMethod(Files.readString(file).strip())));
        assertTrue(assertThrows(Commands.UsageException.class, () -> DisassembleCommand.disassemble(apk, "p.Api",
                "nope", null, null, null, null)).getMessage().contains("get(I)V"));
    }

    @Test
    void xrefsToAMethodGiveCallerDexAndOffset() throws Exception {
        Map<String, Object> out = xrefs(apk(), "p.Api", "get", null, "(I)V", null, 10);
        assertEquals(1, out.get("total"));
        Map<String, Object> hit = rows(out, "refs").get(0);
        // two const-string (2 units each) and one const/4 (1 unit) come first
        assertEquals(Json.obj("class", "p.User", "method", "run()V", "offset", 5, "op", "invoke-static",
                "target", "Lp/Api;->get(I)V", "dex", "classes2.dex"), hit);
        assertEquals(0, xrefs(apk(), "p.Api", "get", null, "(J)V", null, 10).get("total"));
    }

    @Test
    void xrefsToAFieldAClassAndSeveralClasses() throws Exception {
        assertEquals("sput", rows(xrefs(apk(), "p.Api", null, "hits", null, null, 10), "refs").get(0).get("op"));
        // the call, the field write and the array type of const-class
        assertEquals(3, xrefs(apk(), "p.Api", null, null, null, null, 10).get("total"));
        assertEquals(4, xrefs(apk(), "p.Api,android.util.Log", null, null, null, null, 10).get("total"));
    }

    @Test
    void xrefsLimitKeepsTheTotal() throws Exception {
        Map<String, Object> out = xrefs(apk(), "p.Api", null, null, null, null, 1);
        assertEquals(List.of(3, 1, true), List.of(out.get("total"), out.get("shown"), out.get("truncated")));
    }

    @Test
    void stringXrefsIncludeStaticValues() throws Exception {
        Map<String, Object> hit = rows(xrefs(apk(), null, null, null, null, "https://a.example/key", 10),
                "refs").get(0);
        assertEquals("URL", hit.get("field"));
        assertEquals("static-value", hit.get("op"));
    }

    @Test
    void xrefsRefusesAnUnclearQuery() {
        assertThrows(Commands.UsageException.class, () -> XrefsCommand.query(null, "m", null, null, null));
        assertThrows(Commands.UsageException.class, () -> XrefsCommand.query("a.B", null, null, null, "s"));
        assertThrows(Commands.UsageException.class, () -> XrefsCommand.query("a.B", "m", "f", null, null));
        assertThrows(Commands.UsageException.class, () -> XrefsCommand.query("a.B", null, null, "()V", null));
    }

    @Test
    void stringsByRegexWithUsage() throws Exception {
        Map<String, Object> table = StringsCommand.strings(apk(), "^https://", false, 10, null, null);
        assertEquals(2, table.get("total"));
        assertEquals(List.of("classes.dex"), rows(table, "strings").get(0).get("dexes"));
        Map<String, Object> used = StringsCommand.strings(apk(), "^https://|^run$", true, 10, null, null);
        // "run" is only a method name, so usage leaves it out
        assertEquals(2, used.get("total"));
        assertEquals(List.of("classes.dex: p.Api->URL (static value)"),
                rows(used, "strings").get(0).get("used_by"));
        assertEquals(List.of("classes2.dex: p.User->run()V"), rows(used, "strings").get(1).get("used_by"));
        assertThrows(Commands.UsageException.class,
                () -> StringsCommand.strings(apk(), "(", false, 10, null, null));
    }

    @Test
    void methodsByFlagAndName() throws Exception {
        Map<String, Object> out = MethodsCommand.methods(apk(), null, null, "NATIVE", false, 10, null, null);
        assertEquals(1, out.get("total"));
        assertEquals("raw", rows(out, "methods").get(0).get("method"));
        assertEquals("([B)I", rows(out, "methods").get(0).get("descriptor"));
        assertEquals(4, out.get("methods_scanned"));
        assertEquals(2, MethodsCommand.methods(apk(), "Api", "GET", null, false, 10, null, null).get("total"));
    }

    @Test
    void methodCallsCrossDexesAndReachFrameworkMethods() throws Exception {
        Map<String, Object> run = rows(MethodsCommand.methods(apk(), "p.User", null, null, true, 10, null, null),
                "methods").get(0);
        assertEquals(List.of("Lp/Api;->get(I)V",
                "Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I"), run.get("callees"));
        Map<String, Object> log = rows(MethodsCommand.methods(apk(), "android.util.Log", null, null, true, 10,
                null, null), "methods").get(0);
        assertEquals(true, log.get("external"));
        assertEquals(List.of("Lp/User;->run()V"), log.get("callers"));
    }
}
