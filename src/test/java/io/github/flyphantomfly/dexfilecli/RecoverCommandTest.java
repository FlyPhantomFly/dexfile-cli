package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.WriteOptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/** coverage and recover, over a d8 dex whose method bodies are taken out the way packers do it. */
class RecoverCommandTest {

    private static final byte[] GOOD = D8Fixture.dex();

    enum How { MISSING, ZEROED, MALFORMED }

    private static int[] uleb(byte[] data, int at) {
        int value = 0;
        int shift = 0;
        do {
            value |= (data[at] & 0x7F) << shift;
            shift += 7;
        } while (data[at++] < 0);
        return new int[]{value, at};
    }

    /** Takes the code from the methods named; class_data keeps its length, as in a real dump. */
    static byte[] strip(byte[] dex, How how, String... names) {
        byte[] out = dex.clone();
        Set<String> wanted = Set.of(names);
        var cache = DexIO.readCache(dex);
        int defs = DexHeader.s32(dex, 100);
        int stripped = 0;
        for (int c = 0; c < DexHeader.s32(dex, 96); c++) {
            int at = DexHeader.s32(dex, defs + 32 * c + 24);
            int[] counts = new int[4];
            for (int i = 0; i < 4; i++) {
                int[] v = uleb(dex, at);
                counts[i] = v[0];
                at = v[1];
            }
            for (int i = 0; i < 2 * (counts[0] + counts[1]); i++) {
                at = uleb(dex, at)[1];
            }
            for (int run = 2; run < 4; run++) {
                int index = 0;
                for (int i = 0; i < counts[run]; i++) {
                    int[] v = uleb(dex, at);
                    index += v[0];
                    int code = uleb(dex, v[1])[1];
                    int[] off = uleb(dex, code);
                    at = off[1];
                    if (!wanted.contains(cache.getMethod(index).getName())) {
                        continue;
                    }
                    stripped++;
                    if (how == How.ZEROED) {
                        int units = DexHeader.s32(dex, off[0] + 12);
                        Arrays.fill(out, off[0] + 16, off[0] + 16 + 2 * units, (byte) 0);
                        continue;
                    }
                    for (int b = code; b < at; b++) { // an odd offset is never a code item
                        out[b] = (byte) ((how == How.MISSING ? 0 : 1) | (b < at - 1 ? 0x80 : 0));
                    }
                }
            }
        }
        assertEquals(names.length, stripped);
        return out;
    }

    private static Path write(Path dir, String name, byte[] data) throws Exception {
        return Files.write(dir.resolve(name), data);
    }

    private static Map<String, Object> coverage(Path file) {
        return Commands.coverage(file.toString(), 200, null, null);
    }

    private static Map<String, Object> recover(Path base, Path restored, Path out) {
        return Commands.recover(base.toString(), restored.toString(), out.toString(), 200, null, null, false);
    }

    /** What the library writes for the whole dex: recovery must give exactly this. */
    private static byte[] rewritten(Path dir) throws Exception {
        Path good = write(dir, "good.dex", GOOD);
        Path out = dir.resolve("rewritten.dex");
        Commands.convert(good.toString(), "037", out.toString(), null, null, false);
        return Files.readAllBytes(out);
    }

    @Test
    void coverageOfAWholeDexIsOne(@TempDir Path dir) throws Exception {
        Map<String, Object> out = coverage(write(dir, "a.dex", GOOD));
        assertEquals(5, out.get("present"));
        assertEquals(5, out.get("concrete"));
        assertEquals(1.0, out.get("recovery_rate"));
        assertEquals(List.of(), out.get("without_code"));
    }

    @Test
    void coverageNamesEachMethodThatLacksCodeAndWhy(@TempDir Path dir) throws Exception {
        byte[] dex = strip(strip(strip(GOOD, How.ZEROED, "sum"), How.MALFORMED, "mix"), How.MISSING, "guarded");
        Map<String, Object> out = coverage(write(dir, "a.dex", dex));
        assertEquals(List.of(2, 1, 1, 1), List.of(out.get("present"), out.get("missing"), out.get("zeroed"),
                out.get("malformed")));
        assertEquals(0.4, out.get("recovery_rate"));
        String rows = out.get("without_code").toString();
        assertTrue(rows.contains("method=guarded, descriptor=(Ljava/lang/String;)Ljava/lang/String;, "
                + "method_index=1, state=missing"), rows);
        assertTrue(rows.contains("method=sum") && rows.contains("state=zeroed"), rows);
        assertTrue(rows.contains("method=mix") && rows.contains("state=malformed"), rows);
        Map<String, Object> capped = Commands.coverage(dir.resolve("a.dex").toString(), 1, null, null);
        assertEquals(3, capped.get("without_code_total"));
        assertEquals(true, capped.get("truncated"));
    }

    @Test
    void coverageCountsAbstractAndNativeApart(@TempDir Path dir) throws Exception {
        Path smali = Files.writeString(dir.resolve("N.smali"), """
                .class public abstract Lx/N;
                .super Ljava/lang/Object;
                .method public abstract a()V
                .end method
                .method public native n()V
                .end method
                """);
        Path dex = dir.resolve("n.dex");
        Commands.assemble(smali.toString(), dex.toString(), null, null);
        Map<String, Object> out = coverage(dex);
        assertEquals(List.of(2, 1, 1, 0), List.of(out.get("methods"), out.get("native"), out.get("abstract"),
                out.get("concrete")));
        assertNull(out.get("recovery_rate")); // nothing should have code: no rate, not 100%
    }

    /** The SDK framework dexes: a code item for every method, with no instructions in it. */
    @Test
    void aCodeItemWithNoInstructionsIsNotCode(@TempDir Path dir) throws Exception {
        byte[] whole = rewritten(dir);
        byte[] dex = GOOD.clone();
        for (RawCode.Klass cls : RawCode.walk(GOOD, 0)) {
            for (RawCode.Method m : cls.methods()) {
                DexHeader.put32(dex, m.codeOff() + 12, 0);
            }
        }
        Path base = write(dir, "base.dex", dex); // guarded still lists its try blocks
        assertEquals(List.of(0, 4, 1), List.of(coverage(base).get("present"), coverage(base).get("zeroed"),
                coverage(base).get("malformed")));
        recover(base, dir.resolve("good.dex"), dir.resolve("out.dex"));
        assertArrayEquals(whole, Files.readAllBytes(dir.resolve("out.dex")));
    }

    @Test
    void coverageReadsApksAndContainers(@TempDir Path dir) throws Exception {
        Path apk = Audit20261224Test.zipOf(dir, "app.apk", new java.util.TreeMap<>(Map.of(
                "classes.dex", GOOD, "classes2.dex", strip(GOOD, How.MISSING, "sum"),
                "classes3.dex", "junk junk junk".getBytes())));
        Map<String, Object> out = coverage(apk);
        assertEquals(2, out.get("dexes_scanned"));
        assertEquals(10, out.get("methods"));
        assertTrue(out.get("without_code").toString().contains("dex=classes2.dex"), out.toString());
        assertTrue(out.get("skipped").toString().contains("name=classes3.dex"), out.toString());

        byte[] container = DexIO.writeDexContainer(WriteOptions.defaultOptions().withDexVersion(DexVersion.DEX041)
                .withTargetApi(35), DexIO.read(Audit20261224Test.oneClassDex("La/A;")), DexIO.read(GOOD));
        Map<String, Object> parts = coverage(write(dir, "c.dex", container));
        assertEquals(6, parts.get("present"));
        assertEquals(2, ((List<?>) parts.get("dexes")).size());
    }

    @Test
    void otherCommandsPointAtCoverageWhenCodeIsMissing(@TempDir Path dir) throws Exception {
        Path dex = write(dir, "a.dex", strip(GOOD, How.MISSING, "sum"));
        var e = assertThrows(DexIO.InvalidDexFile.class,
                () -> Commands.validate(dex.toString(), null, null, null));
        assertTrue(e.getMessage().contains("Implementation is null") && e.getMessage().contains("coverage"),
                e.getMessage());
    }

    @Test
    void recoveredCodeIsTheWholeOriginal(@TempDir Path dir) throws Exception {
        byte[] whole = rewritten(dir);
        for (How how : How.values()) {
            Path base = write(dir, "base.dex", strip(GOOD, how, "guarded", "<init>", "sum"));
            Path out = dir.resolve(how + ".dex");
            Map<String, Object> result = recover(base, dir.resolve("good.dex"), out);
            assertEquals(3, result.get("recovered"), result.toString());
            assertEquals(0, result.get("still_without_code"));
            assertNull(result.get("warning"));
            assertArrayEquals(whole, Files.readAllBytes(out), how.toString()); // tries, debug info and names too
        }
    }

    @Test
    void aMethodNobodyHasStaysWithoutCodeAndCanBeRecoveredLater(@TempDir Path dir) throws Exception {
        byte[] whole = rewritten(dir);
        Path base = write(dir, "base.dex", strip(GOOD, How.MISSING, "guarded", "sum"));
        Path first = write(dir, "first.dex", strip(GOOD, How.MISSING, "sum"));
        Path partial = dir.resolve("partial.dex");
        Map<String, Object> result = recover(base, first, partial);
        assertEquals(List.of(1, 1), List.of(result.get("recovered"), result.get("still_without_code")));
        assertTrue(result.get("unrecovered_methods").toString().contains("missing in the restored dex too"));
        assertTrue(result.get("warning").toString().contains("ART refuses"));
        // no placeholder body in the output: the method has no code, as before
        assertEquals(1, coverage(partial).get("missing"));

        Path second = write(dir, "second.dex", strip(GOOD, How.ZEROED, "guarded"));
        assertEquals(1, recover(partial, second, dir.resolve("done.dex")).get("recovered"));
        assertArrayEquals(whole, Files.readAllBytes(dir.resolve("done.dex")));
    }

    /** The restored dex has other id tables, so a match by method index would take the wrong body. */
    @Test
    void methodsArePairedByNameNotIndex(@TempDir Path dir) throws Exception {
        byte[] whole = rewritten(dir);
        Path extra = write(dir, "extra.dex", Audit20261224Test.oneClassDex("La/First;"));
        Path merged = dir.resolve("merged.dex");
        Commands.merge(List.of(extra.toString(), dir.resolve("good.dex").toString()), merged.toString(),
                null, null, false, false);
        assertNotEquals(DexIO.readCache(GOOD).getMethod(1), DexIO.readCache(Files.readAllBytes(merged)).getMethod(1));
        Path base = write(dir, "base.dex", strip(GOOD, How.MISSING, "guarded", "sum", "mix"));
        recover(base, merged, dir.resolve("out.dex"));
        assertArrayEquals(whole, Files.readAllBytes(dir.resolve("out.dex")));
    }

    @Test
    void aBodyThatCannotFitIsNotTaken(@TempDir Path dir) throws Exception {
        String smali = """
                .class public Lx/S;
                .super Ljava/lang/Object;
                .method public %s m(I)I
                    .registers 3
                    return p1
                .end method
                """;
        byte[][] dex = new byte[2][];
        for (int i = 0; i < 2; i++) {
            Path text = Files.writeString(dir.resolve(i + ".smali"),
                    smali.formatted(i == 0 ? "" : "static").replace("p1", i == 0 ? "p1" : "p0"));
            Commands.assemble(text.toString(), dir.resolve(i + ".dex").toString(), null, null);
            dex[i] = Files.readAllBytes(dir.resolve(i + ".dex"));
        }
        Path base = write(dir, "base.dex", strip(dex[0], How.MISSING, "m"));
        Path out = dir.resolve("out.dex");
        Map<String, Object> result = recover(base, dir.resolve("1.dex"), out);
        assertEquals(false, result.get("written"));
        assertTrue(result.get("unrecovered_methods").toString().contains("static in only one"), result.toString());
        assertFalse(Files.exists(out));
    }

    @Test
    void nothingToRecoverWritesNothing(@TempDir Path dir) throws Exception {
        Path good = write(dir, "good.dex", GOOD);
        Map<String, Object> result = recover(good, good, dir.resolve("out.dex"));
        assertEquals(List.of(0, false), List.of(result.get("recovered"), result.get("written")));
        assertFalse(Files.exists(dir.resolve("out.dex")));
    }
}
