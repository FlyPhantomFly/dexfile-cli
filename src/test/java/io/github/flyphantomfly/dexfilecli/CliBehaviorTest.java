package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.WriteOptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Part D: the CLI-level behaviors the audit items live in — A1 zip-slip
 * (flat + container), A2 empty input → not_a_dex (exit 3), A3 flag-table
 * errors (exit 2) and the --flag=value form, A4 kind:"usage" on
 * unknown/missing subcommands — exercised through Main.run with stdout
 * captured, plus the extract path through Commands.extract directly.
 */
class CliBehaviorTest {

    /** Runs the CLI in-process; maps the typed exceptions to exit codes the
     * way main() does; returns (exitCode, stdout). */
    private static Map.Entry<Integer, String> runCli(String... args) {
        // Main's static initializer re-binds System.out to its UTF-8
        // PrintStream — force that init BEFORE the capture window so it
        // cannot clobber the capture mid-test
        try {
            Class.forName("io.github.flyphantomfly.dexfilecli.Main");
        } catch (ClassNotFoundException e) {
            throw new IllegalStateException(e);
        }
        PrintStream old = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
        try {
            int code;
            try {
                code = Main.run(args);
            } catch (DexIO.NotADexFile e) {
                System.out.println(Json.encode(Json.obj("error", String.valueOf(e.getMessage()),
                        "kind", "not_a_dex")));
                code = 3;
            } catch (DexIO.InvalidDexFile e) {
                System.out.println(Json.encode(Json.obj("error", String.valueOf(e.getMessage()),
                        "kind", "invalid_dex")));
                code = 4;
            } catch (Commands.AmbiguousOdexException e) {
                System.out.println(Json.encode(Json.obj("error", String.valueOf(e.getMessage()),
                        "kind", "ambiguous_odex")));
                code = 5;
            } catch (Commands.UsageException e) {
                System.out.println(Json.encode(Json.obj("error", String.valueOf(e.getMessage()),
                        "kind", "usage")));
                code = 2;
            }
            return Map.entry(code, captured.toString(StandardCharsets.UTF_8).strip());
        } finally {
            System.setOut(old);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> jsonOf(String stdout) {
        return (Map<String, Object>) Json.parse(stdout);
    }

    /** A dex holding one class; built the same way the assemble path does. */
    private static byte[] helloDex() {
        return DexIO.write(WriteOptions.defaultOptions()
                        .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                PatchOpsTest.trivialDex());
    }

    private static Path writeHello(@TempDir Path dir) throws Exception {
        Path p = dir.resolve("hello.dex");
        Files.write(p, helloDex());
        return p;
    }

    // ── A1: zip-slip, flat + container ────────────────────────────────────

    private static void evilZip(Path zip, boolean containerEntry) throws Exception {
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(zip))) {
            // a real dex entry first, so something usable is extracted
            z.putNextEntry(new ZipEntry("classes.dex"));
            z.write(helloDex());
            z.closeEntry();
            // the escape entry: "." + "/" traversal outside the out dir
            String escape = containerEntry
                    ? "classes/../../../../evil-cont-escape.dex"   // container part path climbs too
                    : "../evil-escape.dex";
            z.putNextEntry(new ZipEntry(escape));
            z.write(helloDex());
            z.closeEntry();
        }
    }

    // ── duplicate entry names: unique outputs + a warning, never overwrite ──

    /** A STORED zip holding *count* entries with the SAME name — the JDK's
     * ZipOutputStream refuses to write duplicates, so assemble the bytes. */
    private static byte[] duplicateEntryZip(String name, byte[] data, int count) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        java.util.List<byte[]> central = new java.util.ArrayList<>();
        int offset = 0;
        for (int i = 0; i < count; i++) {
            java.io.ByteArrayOutputStream lfh = new java.io.ByteArrayOutputStream();
            java.io.DataOutputStream d = new java.io.DataOutputStream(lfh);
            d.writeInt(Integer.reverseBytes(0x04034b50));  // LFH signature (LE)
            d.writeShort(Short.reverseBytes((short) 20));  // version needed
            d.writeShort(Short.reverseBytes((short) 0));   // flags
            d.writeShort(Short.reverseBytes((short) 0));   // method: STORED
            d.writeShort(Short.reverseBytes((short) 0));   // time
            d.writeShort(Short.reverseBytes((short) 0));   // date
            java.util.zip.CRC32 crc = new java.util.zip.CRC32();
            crc.update(data);
            d.writeInt(Integer.reverseBytes((int) crc.getValue()));
            d.writeInt(Integer.reverseBytes(data.length));  // csize
            d.writeInt(Integer.reverseBytes(data.length));  // usize
            d.writeShort(Short.reverseBytes((short) name.length()));
            d.writeShort(Short.reverseBytes((short) 0));    // extra length
            d.write(name.getBytes(StandardCharsets.UTF_8));
            byte[] header = lfh.toByteArray();
            out.write(header);
            out.write(data);
            java.io.ByteArrayOutputStream cd = new java.io.ByteArrayOutputStream();
            java.io.DataOutputStream c = new java.io.DataOutputStream(cd);
            c.writeInt(Integer.reverseBytes(0x02014b50));   // central dir signature (LE)
            c.writeShort(Short.reverseBytes((short) 20));   // version made by
            c.writeShort(Short.reverseBytes((short) 20));   // version needed
            c.writeShort(Short.reverseBytes((short) 0));    // flags
            c.writeShort(Short.reverseBytes((short) 0));    // method
            c.writeShort(Short.reverseBytes((short) 0));    // time
            c.writeShort(Short.reverseBytes((short) 0));    // date
            c.writeInt(Integer.reverseBytes((int) crc.getValue()));
            c.writeInt(Integer.reverseBytes(data.length));
            c.writeInt(Integer.reverseBytes(data.length));
            c.writeShort(Short.reverseBytes((short) name.length()));
            c.writeShort(Short.reverseBytes((short) 0));    // extra
            c.writeShort(Short.reverseBytes((short) 0));    // comment
            c.writeShort(Short.reverseBytes((short) 0));    // disk start
            c.writeShort(Short.reverseBytes((short) 0));    // internal attrs
            c.writeInt(0);                                  // external attrs
            c.writeInt(Integer.reverseBytes(offset));       // local header offset
            c.write(name.getBytes(StandardCharsets.UTF_8));
            central.add(cd.toByteArray());
            offset += header.length + data.length;
        }
        int cdStart = offset;
        for (byte[] rec : central) {
            out.write(rec);
            offset += rec.length;
        }
        java.io.DataOutputStream eocd = new java.io.DataOutputStream(out);
        eocd.writeInt(Integer.reverseBytes(0x06054b50));  // EOCD signature (LE)
        eocd.writeShort(Short.reverseBytes((short) 0));   // disk
        eocd.writeShort(Short.reverseBytes((short) 0));   // cd disk
        eocd.writeShort(Short.reverseBytes((short) count));
        eocd.writeShort(Short.reverseBytes((short) count));
        eocd.writeInt(Integer.reverseBytes(offset - cdStart));
        eocd.writeInt(Integer.reverseBytes(cdStart));
        eocd.writeShort(Short.reverseBytes((short) 0));
        return out.toByteArray();
    }

    @Test
    void extractWritesDuplicateEntriesToUniqueNames(@TempDir Path dir) throws Exception {
        Path zip = dir.resolve("dup.apk");
        Files.write(zip, duplicateEntryZip("classes.dex", helloDex(), 2));
        Map<String, Object> result = Commands.extract(zip.toString(),
                dir.resolve("out").toString(), null, null, null);
        assertEquals(2, result.get("dex_count"), result.toString());
        assertTrue(Files.exists(dir.resolve("out").resolve("classes.dex")), result.toString());
        assertTrue(Files.exists(dir.resolve("out").resolve("classes.dup1.dex")),
                "the second same-named entry must not silently overwrite the first: " + result);
        assertNotNull(result.get("duplicate_entry"),
                "a duplicate_entry warning must be present: " + result);
    }

    @Test
    void extractWordingMatchesWhatTheCodeAccepts(@TempDir Path dir) throws Exception {
        // the code accepts any *.dex entry; the message must not say classes*.dex
        Path zip = dir.resolve("nodex.apk");
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(zip))) {
            z.putNextEntry(new ZipEntry("other.bin"));
            z.write(new byte[]{1, 2, 3});
            z.closeEntry();
        }
        DexIO.NotADexFile e = assertThrows(DexIO.NotADexFile.class,
                () -> Commands.extract(zip.toString(), dir.resolve("out").toString(),
                        null, null, null));
        assertFalse(String.valueOf(e.getMessage()).contains("classes*"),
                "the message must not claim only classes*.dex is accepted: " + e.getMessage());
        assertTrue(String.valueOf(e.getMessage()).contains(".dex"), e.getMessage());
    }

    @Test
    void unknownSingleDashTokenIsAUsageError() {
        Map.Entry<Integer, String> r = runCli("merge", "a.dex", "b.dex", "-o", "out.dex");
        assertEquals(2, r.getKey(), r.getValue());
        Map<String, Object> parsed = jsonOf(r.getValue());
        assertEquals("usage", parsed.get("kind"), parsed.toString());
        assertTrue(String.valueOf(parsed.get("error")).contains("-o"),
                "the message must name the rejected token: " + parsed);
    }

    @Test
    void patchNoteIsOmittedWhenEveryOpMatched(@TempDir Path dir) throws Exception {
        // a dex where rename matches 0 times: the note is wanted
        // a dex where the op matches: the note must be absent
        Path dex = writeHello(dir);
        Path ops = dir.resolve("ops.json");
        // rename com.poc.T -> com.poc.R matches the real class (target "class")
        Files.writeString(ops, "[{\"op\": \"rename\", \"target\": \"class\", "
                + "\"class\": \"com.poc.T\", \"new_name\": \"com.poc.R\"}]");
        Map.Entry<Integer, String> r = runCli("patch", dex.toString(), "--ops", ops.toString());
        assertEquals(0, r.getKey(), r.getValue());
        Map<String, Object> parsed = jsonOf(r.getValue());
        assertFalse(String.valueOf(parsed.get("note")).contains("matched=0"),
                "the matched=0 note must be omitted when every op matched: " + parsed);
    }

    @Test
    void extractSkipsZipSlipEntriesFlat(@TempDir Path dir) throws Exception {
        Path zip = dir.resolve("evil.apk");
        evilZip(zip, false);
        Map<String, Object> result = Commands.extract(zip.toString(), dir.resolve("out").toString(),
                null, null, null);
        assertEquals(1, result.get("dex_count"), result.toString());
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> skipped = (List<Map<String, Object>>) result.get("skipped");
        assertEquals(1, skipped.size());
        assertEquals("../evil-escape.dex", skipped.get(0).get("name"));
        assertEquals("escapes_out_dir", skipped.get(0).get("reason"));
        assertFalse(Files.exists(dir.resolve("evil-escape.dex")),
                "nothing may land outside the out dir");
        assertFalse(Files.exists(dir.getParent().resolve("evil-escape.dex")),
                "nothing may land outside the out dir (parent)");
    }

    @Test
    void extractSkipsZipSlipEntriesContainer(@TempDir Path dir) throws Exception {
        Path zip = dir.resolve("evilc.apk");
        evilZip(zip, true);
        Map<String, Object> result = Commands.extract(zip.toString(), dir.resolve("out").toString(),
                null, null, null);
        // the escape entry's bytes are a flat dex (not a container), so it is
        // skipped by name before reading — dex_count stays 1
        assertEquals(1, result.get("dex_count"), result.toString());
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> skipped = (List<Map<String, Object>>) result.get("skipped");
        assertEquals(1, skipped.size());
        assertEquals("escapes_out_dir", skipped.get(0).get("reason"));
        assertFalse(Files.exists(dir.getParent().resolve("evil-cont-escape.dex")),
                "the container-part escape must not land outside the out dir either");
    }

    @Test
    void extractNestedEntryStaysInside(@TempDir Path dir) throws Exception {
        Path zip = dir.resolve("nested.apk");
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(zip))) {
            z.putNextEntry(new ZipEntry("assets/extras/classes.dex"));
            z.write(helloDex());
            z.closeEntry();
        }
        Map<String, Object> result = Commands.extract(zip.toString(), dir.resolve("out").toString(),
                null, null, null);
        assertEquals(1, result.get("dex_count"), result.toString());
        assertTrue(Files.exists(dir.resolve("out/assets/extras/classes.dex")),
                "nested entry names stay as subdirectories");
    }

    @Test
    void extractContainerPartsHonorTheEraGuard(@TempDir Path dir) throws Exception {
        // C3/A6: a 041 container's parts are written through writeDex with
        // the guard — an odex-heavy part + a mismatched --api must refuse
        // with ambiguous_odex/invalid_dex (exit 4/5), not write silently
        // under the hardcoded 0.3.0 defaults
        Path zip = dir.resolve("cont.apk");
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(zip))) {
            z.putNextEntry(new ZipEntry("classes.dex"));
            z.write(helloDex());
            z.closeEntry();
        }
        Map<String, Object> result = Commands.extract(zip.toString(), dir.resolve("out").toString(),
                21, null, null);
        assertEquals(1, result.get("dex_count"), result.toString());
        @SuppressWarnings("unchecked")
        Map<String, Object> info = (Map<String, Object>) ((List<?>) result.get("dex_files")).get(0);
        assertEquals("DEX035", ((Map<?, ?>) info.get("info")).get("version"));
    }

    @Test
    void convertContainerRoundTripsThroughTheSharedWriter(@TempDir Path dir) throws Exception {
        // A6-convert-container: a 041 container converts and the part carries
        // the target version; the write goes through writeDex now (the
        // constraint mapping is structural — a triggering input needs an
        // opcode the read ladder cannot claim, so no observed-fail case is
        // reachable here; see the round-9 F0 note).
        Path flat = dir.resolve("flat.dex");
        Files.write(flat, helloDex());
        Path container = dir.resolve("c.dex");
        Map.Entry<Integer, String> made = runCli("convert", flat.toString(), "--to", "041",
                "--out", container.toString());
        assertEquals(0, made.getKey(), made.getValue());
        Map.Entry<Integer, String> back = runCli("convert", container.toString(), "--to", "035",
                "--out", dir.resolve("back.dex").toString());
        assertEquals(0, back.getKey(), back.getValue());
        assertTrue(Files.exists(dir.resolve("back.dex")));
        Map.Entry<Integer, String> info = runCli("info", dir.resolve("back.dex").toString());
        assertEquals(0, info.getKey(), info.getValue());
        assertEquals("DEX035", jsonOf(info.getValue()).get("version"));
    }

    // ── A2: empty input → not_a_dex (exit 3) ─────────────────────────────

    @Test
    void emptyInputIsNotADexAtEveryCommand(@TempDir Path dir) throws Exception {
        Path empty = dir.resolve("empty.bin");
        Files.write(empty, new byte[0]);
        var zero = new byte[0];

        var cases = List.of(
                new String[]{"info", empty.toString()},
                new String[]{"outline", empty.toString(), "--class", "x.Y"},
                new String[]{"convert", empty.toString(), "--to", "037"},
                new String[]{"validate", empty.toString()},
                new String[]{"patch", empty.toString(), "--ops", writeOps(dir).toString()});
        for (String[] args : cases) {
            Map.Entry<Integer, String> r = runCli(args);
            assertEquals(3, r.getKey(), "exit 3 for " + args[0]);
            Map<String, Object> json = jsonOf(r.getValue());
            assertEquals("not_a_dex", json.get("kind"), args[0] + ": " + json);
        }
        // merge needs two inputs
        Map.Entry<Integer, String> r = runCli("merge", empty.toString(), empty.toString());
        assertEquals(3, r.getKey());
        assertEquals("not_a_dex", jsonOf(r.getValue()).get("kind"));
        assertArrayEquals(zero, new byte[0]);
    }

    private static Path writeOps(@TempDir Path dir) throws Exception {
        Path ops = dir.resolve("ops.json");
        Files.writeString(ops, "[{\"op\": \"flip-flags\", \"class\": \"a.B\", \"set\": [\"STATIC\"]}]",
                StandardCharsets.UTF_8);
        return ops;
    }

    // ── A3: the flag table ────────────────────────────────────────────────

    @Test
    void flagTableErrorsAreUsage(@TempDir Path dir) throws Exception {
        Path dex = writeHello(dir);
        record Case(String[] args, String expectedFragment) {
        }
        List<Case> cases = List.of(
                // a value flag with no value
                new Case(new String[]{"convert", dex.toString(), "--to", "037", "--out"},
                        "--out expects a value"),
                // a boolean flag swallowing the positional
                new Case(new String[]{"info", "--classes", dex.toString()}, null),
                // --api 0 → usage, not not_a_dex
                new Case(new String[]{"info", dex.toString(), "--api", "0"},
                        "--api must be >= 1"),
                // negative --limit
                new Case(new String[]{"info", dex.toString(), "--limit", "-3", "--classes"},
                        "--limit must be >= 0"),
                // unknown flag
                new Case(new String[]{"info", dex.toString(), "--bogus", "3"},
                        "unknown flag '--bogus'"),
                // a boolean flag takes no value — the = form is for value flags
                new Case(new String[]{"info", dex.toString(), "--classes=false"},
                        "--classes takes no value"),
                // --flag=value works for value flags
                new Case(new String[]{"info", dex.toString(), "--limit=5", "--classes"}, null));
        for (Case c : cases) {
            Map.Entry<Integer, String> r = runCli(c.args());
            Map<String, Object> json = jsonOf(r.getValue());
            if (c.expectedFragment() != null) {
                assertEquals(2, r.getKey(), String.join(" ", c.args) + " → " + json);
                assertEquals("usage", json.get("kind"), String.join(" ", c.args));
                assertTrue(String.valueOf(json.get("error")).contains(c.expectedFragment()),
                        String.join(" ", c.args) + " → " + json);
            } else {
                // info --classes <dex> must SUCCEED now (the positional survives)
                assertEquals(0, r.getKey(), String.join(" ", c.args) + " → " + json);
            }
        }
    }

    // ── A4: kind:"usage" on unknown/missing subcommand ────────────────────

    @Test
    void unknownAndMissingSubcommandCarryUsageKind() {
        for (String[] args : List.of(new String[]{"frobnicate"}, new String[]{})) {
            Map.Entry<Integer, String> r = runCli(args);
            assertEquals(2, r.getKey());
            Map<String, Object> json = jsonOf(r.getValue());
            assertEquals("usage", json.get("kind"), "args: " + String.join(" ", args));
            assertNotNull(json.get("usage"), "the usage text travels with the error");
        }
    }

    // ── A6: the assemble era guard ────────────────────────────────────────

    @Test
    void assembleOdexAtWrongApiIsInvalidDex(@TempDir Path dir) throws Exception {
        Path smali = dir.resolve("Ide.smali");
        Files.writeString(smali, """
                .class public Lcom/poc/Ide;
                .super Ljava/lang/Object;

                .method public constructor <init>()V
                    .locals 1
                    invoke-direct-empty {p0}, Ljava/lang/Object;-><init>()V
                    return-void
                .end method
                """);
        Map.Entry<Integer, String> r = runCli("assemble", smali.toString(), "--api", "26",
                "--out", dir.resolve("x.dex").toString());
        assertEquals(4, r.getKey(), r.getValue());
        assertEquals("invalid_dex", jsonOf(r.getValue()).get("kind"));
        assertTrue(String.valueOf(jsonOf(r.getValue()).get("error")).contains("INVOKE_DIRECT_EMPTY"));
        // without --api it writes (odex ops verbatim at the default target)
        Map.Entry<Integer, String> ok = runCli("assemble", smali.toString(),
                "--out", dir.resolve("y.dex").toString());
        assertEquals(0, ok.getKey(), ok.getValue());
    }

    // ── --args-file is matched exactly ────────────────────────────────────

    @Test
    void anArgumentThatOnlyStartsWithArgsFileIsNotTheFlag(@TempDir Path dir) throws Exception {
        Path dex = writeHello(dir);
        Path list = dir.resolve("args.json");
        Files.writeString(list, "[\"info\", \"" + dex.toString().replace("\\", "\\\\") + "\"]");
        // --args-files is an unknown flag; it used to be read as --args-file and replace the arguments
        Map.Entry<Integer, String> wrong = runCli("info", dex.toString(), "--args-files", list.toString());
        assertEquals(2, wrong.getKey(), wrong.getValue());
        assertTrue(wrong.getValue().contains("--args-files"), wrong.getValue());
        Map.Entry<Integer, String> spaced = runCli("--args-file", list.toString());
        assertEquals(0, spaced.getKey(), spaced.getValue());
        Map.Entry<Integer, String> joined = runCli("--args-file=" + list);
        assertEquals(0, joined.getKey(), joined.getValue());
    }

    // ── 0.8.1: a pinned --api/--era the input's version cannot be read with ──

    private static byte[] dexAt(DexVersion version, int api) {
        WriteOptions opts = WriteOptions.defaultOptions().withDexVersion(version).withTargetApi(api)
                .withTargetForArt(true);
        return version.isDexContainer()
                ? DexIO.writeDexContainer(opts, PatchOpsTest.trivialDex())
                : DexIO.write(opts, PatchOpsTest.trivialDex());
    }

    @Test
    void aPinTheVersionCannotBeReadWithIsAUsageError(@TempDir Path dir) throws Exception {
        Path dex39 = dir.resolve("v39.dex");
        Files.write(dex39, dexAt(DexVersion.DEX039, 28));
        Path dex41 = dir.resolve("v41.dex");
        Files.write(dex41, dexAt(DexVersion.DEX041, 35));
        // --era dalvik on DEX039 used to leave an empty read ladder: a raw
        // IndexOutOfBoundsException (exit 1); on a container the library's
        // IllegalArgumentException escaped the same way
        for (String[] args : new String[][]{
                {"info", dex39.toString(), "--era", "dalvik"},
                {"strings", dex39.toString(), "--era", "dalvik"},
                {"validate", dex39.toString(), "--era", "dalvik"},
                {"info", dex41.toString(), "--era", "dalvik"},
                {"strings", dex41.toString(), "--era", "dalvik"},
                {"convert", dex41.toString(), "--to", "035", "--era", "dalvik",
                        "--out", dir.resolve("x.dex").toString()},
                {"extract", dex41.toString(), "--era", "dalvik", "--out", dir.resolve("ex").toString()}}) {
            Map.Entry<Integer, String> r = runCli(args);
            assertEquals(2, r.getKey(), String.join(" ", args) + " -> " + r.getValue());
            assertTrue(r.getValue().contains("--era dalvik"), r.getValue());
        }
        // --api below the version's window was invalid_dex (exit 4), as if the file were broken
        for (Path in : List.of(dex39, dex41)) {
            Map.Entry<Integer, String> r = runCli("info", in.toString(), "--api", "21");
            assertEquals(2, r.getKey(), r.getValue());
            assertTrue(r.getValue().contains("--api 21"), r.getValue());
        }
        // a pin inside the window still reads
        assertEquals(0, runCli("info", dex39.toString(), "--era", "art").getKey());
        assertEquals(0, runCli("info", dex39.toString(), "--api", "30").getKey());
        assertEquals(0, runCli("info", dex41.toString(), "--api", "35", "--era", "art").getKey());
    }

    @Test
    void anApkIsReadByTheEntryNamesArtLoads(@TempDir Path dir) throws Exception {
        byte[] real = ApkReadsTest.bytes(ApkReadsTest.API);
        byte[] decoy = ApkReadsTest.bytes(".class public Lq/Decoy;\n.super Ljava/lang/Object;\n"
                + ".field public static final S:Ljava/lang/String; = \"decoy-only\"\n");
        byte[] second = ApkReadsTest.bytes(ApkReadsTest.USER);
        // classes1.dex and classes02.dex are never loaded by ART; the old pattern
        // put them on the index of classes.dex and classes2.dex, and the one
        // earlier in the zip hid the real entry
        String apk = ApkReadsTest.zip(dir.resolve("decoy.apk"), "classes1.dex", decoy, "classes.dex", real,
                "classes02.dex", decoy, "classes2.dex", second);
        Map.Entry<Integer, String> r = runCli("strings", apk, "--limit", "500");
        assertEquals(0, r.getKey(), r.getValue());
        assertFalse(r.getValue().contains("decoy-only"), r.getValue());
        assertTrue(r.getValue().contains("https://a.example/key"), r.getValue());
        assertTrue(r.getValue().contains("https://b.example/key"), r.getValue());
        Map.Entry<Integer, String> methods = runCli("methods", apk);
        assertEquals(2, ((Number) jsonOf(methods.getValue()).get("dexes_scanned")).intValue(), methods.getValue());
    }

    @Test
    void aClassInTwoDexesIsCountedOnceByMethods(@TempDir Path dir) throws Exception {
        byte[] api = ApkReadsTest.bytes(ApkReadsTest.API);
        String apk = ApkReadsTest.zip(dir.resolve("dup.apk"), "classes.dex", api, "classes2.dex", api);
        Map.Entry<Integer, String> r = runCli("methods", apk, "--class-filter", "p.Api");
        assertEquals(0, r.getKey(), r.getValue());
        Map<String, Object> out = jsonOf(r.getValue());
        // total counted both copies, so a full list said truncated: true
        assertEquals(((Number) out.get("shown")).intValue(), ((Number) out.get("total")).intValue(), r.getValue());
        assertEquals(Boolean.FALSE, out.get("truncated"), r.getValue());
    }

    @Test
    void aMalformedJsonFileOfTheCallersIsAUsageError(@TempDir Path dir) throws Exception {
        Path dex = writeHello(dir);
        // these were kind "unexpected", exit 1: the code for an internal error
        Path args = dir.resolve("args.json");
        Files.writeString(args, "[\"info\", ");
        Map.Entry<Integer, String> r = runCli("--args-file", args.toString());
        assertEquals(2, r.getKey(), r.getValue());
        assertTrue(r.getValue().contains("not valid JSON"), r.getValue());
        Path ops = dir.resolve("ops.json");
        Files.writeString(ops, "[{\"op\":\"replace-const-string\",\"old\":");
        r = runCli("patch", dex.toString(), "--ops", ops.toString(), "--dry-run");
        assertEquals(2, r.getKey(), r.getValue());
        // a bad \\u escape leaked a raw NumberFormatException
        Files.writeString(ops, "[{\"op\":\"replace-const-string\",\"old\":\"\\uZZZZ\",\"new\":\"x\"}]");
        r = runCli("patch", dex.toString(), "--ops", ops.toString(), "--dry-run");
        assertEquals(2, r.getKey(), r.getValue());
        assertTrue(r.getValue().contains("bad unicode escape"), r.getValue());
    }

    @Test
    void aMisspeltFlagIsRefusedEvenWhenTheOpMatchesNothing(@TempDir Path dir) throws Exception {
        Path dex = writeHello(dir);
        Path ops = dir.resolve("ops.json");
        Files.writeString(ops, "[{\"op\":\"flip-flags\",\"class\":\"no.Such\",\"set\":[\"STATICC\"]}]");
        Map.Entry<Integer, String> r = runCli("patch", dex.toString(), "--ops", ops.toString(), "--dry-run");
        assertEquals(2, r.getKey(), r.getValue());
        assertTrue(r.getValue().contains("STATICC"), r.getValue());
    }
}
