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

/** DXF-1, xrefs --args: the constants that reach each argument of a call. */
@SuppressWarnings("unchecked")
class ArgsScanTest {

    static final String K = """
            .class public Lx/K;
            .super Ljava/lang/Object;
            .field public static final KEY:Ljava/lang/String; = "k3y"
            .field public static final MODE:I = 0x2
            .field public static mutable:Ljava/lang/String;
            """;

    @TempDir
    Path dir;

    /** A class Lx/Call with one static method m(params) around *body*. */
    private Path dex(String params, String body, String... more) throws Exception {
        String call = """
                .class public Lx/Call;
                .super Ljava/lang/Object;
                .method public static m(%s)V
                    .registers 10
                %s
                    return-void
                .end method
                """.formatted(params, body);
        String[] all = new String[more.length + 2];
        all[0] = call;
        all[1] = K;
        System.arraycopy(more, 0, all, 2, more.length);
        return Files.write(dir.resolve("a.dex"), bytes(all));
    }

    private static Map<String, Object> scan(Path in, String cls, String method) {
        return ArgsScan.args(in.toString(), XrefsCommand.query(cls, method, null, null, null), 200, null, null);
    }

    private static List<Map<String, Object>> calls(Map<String, Object> out) {
        return (List<Map<String, Object>>) out.get("calls");
    }

    /** The values of argument *i* of the only call to x.Sink.*method*. */
    private static List<Map<String, Object>> values(Path in, String method, int i) {
        List<Map<String, Object>> calls = calls(scan(in, "x.Sink", method));
        assertEquals(1, calls.size(), calls.toString());
        List<Map<String, Object>> args = (List<Map<String, Object>>) calls.get(0).get("args");
        return (List<Map<String, Object>>) args.get(i).get("values");
    }

    private static Map<String, Object> only(Path in, String method, int i) {
        List<Map<String, Object>> v = values(in, method, i);
        assertEquals(1, v.size(), v.toString());
        return v.get(0);
    }

    @Test
    void aStringAndAnIntWithItsHex() throws Exception {
        Path in = dex("", """
                    const-string v0, "AES/ECB/PKCS5Padding"
                    const/16 v1, 0x1f4
                    invoke-static {v0, v1}, Lx/Sink;->si(Ljava/lang/String;I)V
                """);
        assertEquals(Map.of("kind", "string", "value", "AES/ECB/PKCS5Padding"), only(in, "si", 0));
        assertEquals(Map.of("kind", "int", "value", 500, "hex", "0x1f4"), only(in, "si", 1));
    }

    @Test
    void aLongTakesTwoRegistersAndTheNextArgumentIsStillFound() throws Exception {
        Path in = dex("", """
                    const-wide v0, 0x123456789L
                    const/4 v2, 0x1
                    invoke-static {v0, v1, v2}, Lx/Sink;->jz(JZ)V
                """);
        assertEquals(Map.of("kind", "long", "value", 0x123456789L, "hex", "0x123456789"), only(in, "jz", 0));
        assertEquals(Map.of("kind", "int", "value", 1, "hex", "0x1"), only(in, "jz", 1));
    }

    @Test
    void floatAndDoubleAreReadFromTheirBitsWhenTheDescriptorSaysSo() throws Exception {
        Path in = dex("", """
                    const/high16 v0, 0x41200000
                    const-wide/high16 v1, 0x4004000000000000L
                    invoke-static {v0, v1, v2}, Lx/Sink;->fd(FD)V
                """);
        assertEquals(Map.of("kind", "float", "value", 10.0), only(in, "fd", 0));
        assertEquals(Map.of("kind", "double", "value", 2.5), only(in, "fd", 1));
    }

    @Test
    void aClassAndANull() throws Exception {
        Path in = dex("", """
                    const-class v0, Lx/K;
                    const/4 v1, 0x0
                    invoke-static {v0, v1}, Lx/Sink;->co(Ljava/lang/Class;Ljava/lang/Object;)V
                """);
        assertEquals(Map.of("kind", "class", "value", "x.K"), only(in, "co", 0));
        assertEquals(Map.of("kind", "null"), only(in, "co", 1));
    }

    @Test
    void aByteArrayFilledByFillArrayDataIsShownAsHex() throws Exception {
        Path in = dex("", """
                    const/4 v0, 0x4
                    new-array v1, v0, [B
                    fill-array-data v1, :key
                    invoke-static {v1}, Lx/Sink;->b([B)V
                    return-void
                    :key
                    .array-data 1
                        0x1t 0x2t -0x1t 0x7ft
                    .end array-data
                """);
        assertEquals(Map.of("kind", "array", "type", "[B", "element_width", 1, "count", 4, "hex", "0102ff7f"),
                only(in, "b", 0));
    }

    @Test
    void anArrayNotFilledByFillArrayDataIsUnresolved() throws Exception {
        Path in = dex("", """
                    const/4 v0, 0x4
                    new-array v1, v0, [B
                    invoke-static {v1}, Lx/Sink;->b([B)V
                """);
        Map<String, Object> v = only(in, "b", 0);
        assertEquals("unresolved", v.get("kind"));
        assertEquals("array", v.get("reason"));
    }

    @Test
    void aStaticFinalFieldIsResolvedToItsInitialValueAndSaysSo() throws Exception {
        Path in = dex("", """
                    sget-object v0, Lx/K;->KEY:Ljava/lang/String;
                    sget v1, Lx/K;->MODE:I
                    invoke-static {v0, v1}, Lx/Sink;->si(Ljava/lang/String;I)V
                """);
        assertEquals(Map.of("kind", "static_field", "field", "Lx/K;->KEY:Ljava/lang/String;", "resolved", true,
                "value", Map.of("kind", "string", "value", "k3y")), only(in, "si", 0));
        assertEquals(Map.of("kind", "int", "value", 2, "hex", "0x2"),
                ((Map<String, Object>) only(in, "si", 1).get("value")));
    }

    @Test
    void aFieldThatIsNotFinalIsUnresolved() throws Exception {
        Path in = dex("", """
                    sget-object v0, Lx/K;->mutable:Ljava/lang/String;
                    invoke-static {v0}, Lx/Sink;->s(Ljava/lang/String;)V
                """);
        Map<String, Object> v = only(in, "s", 0);
        assertEquals("field", v.get("reason"));
        assertTrue(((String) v.get("detail")).startsWith("Lx/K;->mutable:Ljava/lang/String;"), v.toString());
    }

    @Test
    void bothConstantsOfABranchMergeAreListed() throws Exception {
        Path in = dex("I", """
                    if-eqz p0, :other
                    const-string v0, "one"
                    goto :call
                    :other
                    const-string v0, "two"
                    :call
                    invoke-static {v0}, Lx/Sink;->s(Ljava/lang/String;)V
                """);
        List<Object> got = values(in, "s", 0).stream().map(v -> v.get("value")).toList();
        assertEquals(2, got.size(), got.toString());
        assertTrue(got.containsAll(List.of("one", "two")), got.toString());
    }

    @Test
    void aLoopCounterIsTheConstantAndTheComputedValue() throws Exception {
        Path in = dex("", """
                    const/4 v0, 0x0
                    :top
                    invoke-static {v0}, Lx/Sink;->i(I)V
                    add-int/lit8 v0, v0, 0x1
                    const/16 v1, 0xa
                    if-lt v0, v1, :top
                """);
        List<Map<String, Object>> v = values(in, "i", 0);
        assertTrue(v.contains(Map.of("kind", "int", "value", 0, "hex", "0x0")), v.toString());
        assertTrue(v.stream().anyMatch(x -> "computed".equals(x.get("reason"))), v.toString());
    }

    @Test
    void theResultOfACallIsAnUnresolvedReturnValue() throws Exception {
        Path in = dex("", """
                    invoke-static {}, Lx/Other;->name()Ljava/lang/String;
                    move-result-object v0
                    invoke-static {v0}, Lx/Sink;->s(Ljava/lang/String;)V
                """);
        assertEquals(Map.of("kind", "unresolved", "reason", "return value",
                "detail", "Lx/Other;->name()Ljava/lang/String;"), only(in, "s", 0));
    }

    @Test
    void aParameterIsUnresolved() throws Exception {
        Path in = dex("Ljava/lang/String;", """
                    invoke-static {p0}, Lx/Sink;->s(Ljava/lang/String;)V
                """);
        assertEquals(Map.of("kind", "unresolved", "reason", "parameter"), only(in, "s", 0));
    }

    @Test
    void theReceiverIsArgumentZeroAndACallThroughASubclassNamesTheSubclass() throws Exception {
        Path in = dex("", """
                    new-instance v0, Lx/SubSink;
                    invoke-direct {v0}, Lx/SubSink;-><init>()V
                    const-string v1, "file:///android_asset/"
                    invoke-virtual {v0, v1}, Lx/SubSink;->load(Ljava/lang/String;)V
                """);
        Map<String, Object> out = scan(in, "x.SubSink", "load");
        assertEquals(0, out.get("unresolved_total"), "an unresolved receiver alone does not count");
        List<Map<String, Object>> calls = calls(out);
        assertEquals(1, calls.size());
        List<Map<String, Object>> args = (List<Map<String, Object>>) calls.get(0).get("args");
        assertEquals(true, args.get(0).get("receiver"));
        assertEquals("Lx/SubSink;", args.get(0).get("type"));
        assertEquals("new object", ((List<Map<String, Object>>) args.get(0).get("values")).get(0).get("reason"));
        assertNull(args.get(1).get("receiver"));
        assertEquals(List.of(Map.of("kind", "string", "value", "file:///android_asset/")), args.get(1).get("values"));
        assertEquals(0, scan(in, "x.Sink", "load").get("total"), "the call names x.SubSink, not its superclass");
    }

    @Test
    void theCallsOfAnApkAreFoundInEveryDexAndLabelled() throws Exception {
        byte[] one = Files.readAllBytes(dex("", """
                    const-string v0, "a"
                    invoke-static {v0}, Lx/Sink;->s(Ljava/lang/String;)V
                """));
        String apk = zip(dir.resolve("a.apk"), "classes.dex", bytes(K), "classes2.dex", one);
        Map<String, Object> out = ArgsScan.args(apk, XrefsCommand.query("x.Sink", "s", null, null, null), 200,
                null, null);
        assertEquals("classes2.dex", calls(out).get(0).get("dex"));
        assertEquals(0, out.get("unresolved_total"));
    }

    @Test
    void theCliTakesArgsWithClassAndMethodOnly() throws Exception {
        Path in = dex("", """
                    const-string v0, "a"
                    invoke-static {v0}, Lx/Sink;->s(Ljava/lang/String;)V
                """);
        String p = in.toString();
        assertEquals(0, Main.run(new String[]{"xrefs", p, "--class", "x.Sink", "--method", "s", "--args"}));
        assertEquals(0, Main.run(new String[]{"xrefs", p, "--class", "x.Sink", "--method", "s",
                "--descriptor", "(Ljava/lang/String;)V", "--args", "--limit", "1"}));
        for (String[] bad : List.of(
                new String[]{"xrefs", p, "--class", "x.Sink", "--args"},
                new String[]{"xrefs", p, "--class", "x.Sink", "--field", "f", "--args"},
                new String[]{"xrefs", p, "--string", "a", "--args"},
                new String[]{"xrefs", p, "--reflections", "--args"})) {
            assertThrows(Commands.UsageException.class, () -> Main.run(bad), String.join(" ", bad));
        }
    }
}
