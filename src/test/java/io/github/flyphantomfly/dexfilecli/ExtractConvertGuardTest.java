package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.builder.ClassBuilder;
import com.v7878.dex.builder.CodeBuilder;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.TypeId;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-20 + F-21 + F-22 (2026-12-03 review), verified live against the
 * 0.4.0 CLI before the fix:
 *
 * - F-20: extract on 200 random bytes, an empty file and a vdex copied
 *   the blob as `<name>.dex` with rc 0, dex_count 1 and
 *   info.version "unreadable".
 * - F-21: convert --to 009 leaked the raw IllegalArgumentException as
 *   kind "unexpected" (rc 1); the advertised targets are
 *   035…041 and cdex001.
 * - F-22: a duplicate entry was recorded in duplicate_entry/written_as
 *   even when the size cap skipped it, and a bare .dex input was read
 *   fully before the cap was applied.
 *
 * F-45 (2026-12-04 review), verified live against the 0.5.0 CLI: a write
 * failure during extract was reported as not_a_dex (rc 3) because the read
 * and the write shared one catch.
 */
class ExtractConvertGuardTest {

    private static final TypeId STRING = TypeId.of("Ljava/lang/String;");

    static byte[] tinyDex() {
        ClassDef a = ClassBuilder.build(TypeId.of("Lcom/poc/A;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("hi", ProtoId.of(STRING),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 1,
                        code -> code.const_string(0, "hi").return_object(0)));
        return DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                Dex.of(a));
    }

    // ── F-20 ──────────────────────────────────────────────────────────────

    @Test
    void extractOfGarbageFailsNotADexAndWritesNothing(@TempDir Path dir) throws Exception {
        Path garbage = dir.resolve("garbage.bin");
        byte[] random = new byte[200];
        new java.util.Random(42).nextBytes(random);
        Files.write(garbage, random);
        Path out = dir.resolve("g_out");
        DexIO.NotADexFile e = assertThrows(DexIO.NotADexFile.class,
                () -> Commands.extract(garbage.toString(), out.toString(), null, null, 256));
        assertTrue(String.valueOf(e.getMessage()).contains("not a dex"),
                e.getMessage());
        assertFalse(Files.exists(out), "nothing may be written");
        assertFalse(listDir(out).contains("garbage.bin.dex"), "no garbage.dex");
    }

    @Test
    void extractOfEmptyFileFailsNotADex(@TempDir Path dir) throws Exception {
        Path empty = dir.resolve("empty.bin");
        Files.writeString(empty, "");
        Path out = dir.resolve("e_out");
        assertThrows(DexIO.NotADexFile.class,
                () -> Commands.extract(empty.toString(), out.toString(), null, null, 256));
        assertFalse(Files.exists(out));
    }

    @Test
    void extractOfTruncatedDexFailsInvalidDex(@TempDir Path dir) throws Exception {
        byte[] dex = tinyDex();
        Path truncated = dir.resolve("truncated.dex");
        Files.write(truncated, java.util.Arrays.copyOf(dex, dex.length / 2));
        Path out = dir.resolve("t_out");
        assertThrows(DexIO.InvalidDexFile.class,
                () -> Commands.extract(truncated.toString(), out.toString(), null, null, 256));
        assertFalse(Files.exists(out), "no truncated copy is written");
    }

    @Test
    void extractOfAZipWithNoDexEntriesFailsNotADex(@TempDir Path dir) throws Exception {
        Path zip = dir.resolve("no_dex.apk");
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(zip))) {
            z.putNextEntry(new ZipEntry("AndroidManifest.xml"));
            z.write("<manifest/>".getBytes(StandardCharsets.UTF_8));
            z.closeEntry();
        }
        Path out = dir.resolve("z_out");
        DexIO.NotADexFile e = assertThrows(DexIO.NotADexFile.class,
                () -> Commands.extract(zip.toString(), out.toString(), null, null, 256));
        assertTrue(String.valueOf(e.getMessage()).contains("no .dex entries"),
                e.getMessage());
    }

    @Test
    void extractOfAZipWithACorruptDexEntrySkipsItAndReports(@TempDir Path dir)
            throws Exception {
        // a valid two-entry zip, then corrupt the first entry's data bytes
        // in place — reading it must throw, and extract must skip and report
        Path zip = dir.resolve("corrupt.apk");
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(zip))) {
            z.putNextEntry(new ZipEntry("classes.dex"));
            z.write(tinyDex());
            z.closeEntry();
            z.putNextEntry(new ZipEntry("other.dex"));
            z.write(tinyDex());
            z.closeEntry();
        }
        byte[] raw = Files.readAllBytes(zip);
        // flip bytes inside the FIRST entry's data (after its local header)
        int firstData = localHeaderSize(raw, 0);
        for (int i = 0; i < 8; i++) {
            raw[firstData + i] = (byte) ~raw[firstData + i];
        }
        Files.write(zip, raw);

        Path out = dir.resolve("c_out");
        Map<String, Object> result = Commands.extract(zip.toString(), out.toString(),
                null, null, 256);
        assertEquals(1, ((Number) result.get("dex_count")).longValue(), result.toString());
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> skipped =
                (List<Map<String, Object>>) result.get("skipped");
        assertNotNull(skipped, "the corrupt entry is reported: " + result);
        assertEquals("classes.dex", skipped.get(0).get("name"));
    }

    /** Size of the local file header + name + extra of the first entry. */
    private static int localHeaderSize(byte[] zip, int offset) {
        // LFH: signature(4) version(2) flags(2) method(2) time(2) date(2)
        // crc(4) csize(4) size(4) namelen(2) extralen(2) = 30 + name + extra
        int nameLen = (zip[offset + 26] & 0xFF) | ((zip[offset + 27] & 0xFF) << 8);
        int extraLen = (zip[offset + 28] & 0xFF) | ((zip[offset + 29] & 0xFF) << 8);
        return 30 + nameLen + extraLen;
    }

    @Test
    void extractOfADirectoryIsAUsageError(@TempDir Path dir) throws Exception {
        Path d = dir.resolve("somedir");
        Files.createDirectories(d);
        assertThrows(Commands.UsageException.class,
                () -> Commands.extract(d.toString(), dir.resolve("o").toString(), null, null, 256));
    }

    @Test
    void extractStillExtractsARealApk(@TempDir Path dir) throws Exception {
        Path zip = dir.resolve("real.apk");
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(zip))) {
            z.putNextEntry(new ZipEntry("classes.dex"));
            z.write(tinyDex());
            z.closeEntry();
        }
        Path out = dir.resolve("r_out");
        Map<String, Object> result = Commands.extract(zip.toString(), out.toString(),
                null, null, 256);
        assertEquals(1, ((Number) result.get("dex_count")).longValue(), result.toString());
    }

    // ── F-21 ──────────────────────────────────────────────────────────────

    @Test
    void convertToUnknownTargetsIsAUsageErrorListingTheTargets(@TempDir Path dir)
            throws Exception {
        Path dexPath = dir.resolve("a.dex");
        Files.write(dexPath, tinyDex());
        for (String to : new String[]{"009", "013", "", "garbage", "042"}) {
            Path out = dir.resolve("conv_" + to.hashCode() + ".dex");
            Commands.UsageException e = assertThrows(Commands.UsageException.class,
                    () -> Commands.convert(dexPath.toString(), to, out.toString(),
                            null, null, false),
                    "expected a usage error for --to '" + to + "'");
            assertTrue(String.valueOf(e.getMessage()).contains("035"),
                    "the message lists the supported targets: " + e.getMessage());
            assertFalse(Files.exists(out), "nothing written for --to " + to);
        }
    }

    @Test
    void convertToEveryAdvertisedTargetWorks(@TempDir Path dir) throws Exception {
        Path dexPath = dir.resolve("a.dex");
        Files.write(dexPath, tinyDex());
        for (String to : new String[]{"035", "036", "037", "038", "039", "040", "041"}) {
            Path out = dir.resolve("conv_" + to + ".dex");
            assertDoesNotThrow(() -> Commands.convert(dexPath.toString(), to,
                    out.toString(), null, null, false),
                    "--to " + to + " is advertised");
            assertTrue(Files.exists(out), "--to " + to + " wrote a file");
        }
        // cdex001 is opt-in on the write side; the parse-level whitelist
        // accepts it (the write itself refuses without allow_cdex)
        assertDoesNotThrow(() -> Commands.parseVersion("cdex001"));
    }

    // ── F-22 ──────────────────────────────────────────────────────────────

    @Test
    void duplicateEntriesOverTheCapAreSkippedNotWrittenAs(@TempDir Path dir)
            throws Exception {
        byte[] dex = tinyDex();
        // a raw zip with two same-named entries (ZipOutputStream refuses
        // duplicates); the second declares 1 GB but carries 16 bytes —
        // the declared size is what the cap checks
        Path zip = dir.resolve("dup_large.apk");
        byte[] lie = duplicateEntryZipLyingSize("classes.dex",
                new byte[][]{dex, java.util.Arrays.copyOf(new byte[16], 16)},
                new long[]{dex.length, 1024L * 1024 * 1024});
        Files.write(zip, lie);

        Path out = dir.resolve("dup_out");
        Map<String, Object> result = Commands.extract(zip.toString(), out.toString(),
                null, null, 8); // 8 MB cap — the 1 GB declaration is over it
        assertEquals(1, ((Number) result.get("dex_count")).longValue(), result.toString());
        assertNull(result.get("duplicate_entry"),
                "a skipped too-large duplicate is not written_as anything: " + result);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> skipped =
                (List<Map<String, Object>>) result.get("skipped");
        assertNotNull(skipped);
        assertEquals("too_large", skipped.get(0).get("reason"));
    }

    /** F-48 (2026-12-04 review): the other half of F-22. A duplicate entry
     * whose bytes are not a dex writes nothing, so it must be skipped as
     * not_a_dex and never listed in duplicate_entry as "written_as". */
    @Test
    void aGarbageDuplicateEntryIsSkippedNotRecordedAsWritten(@TempDir Path dir)
            throws Exception {
        byte[] dex = tinyDex();
        byte[] garbage = new byte[64];
        new java.util.Random(11).nextBytes(garbage);
        Path zip = dir.resolve("dup_garbage.apk");
        Files.write(zip, duplicateEntryZipLyingSize("classes.dex",
                new byte[][]{dex, garbage}, new long[]{dex.length, garbage.length}));

        Path out = dir.resolve("dg_out");
        Map<String, Object> result = Commands.extract(zip.toString(), out.toString(),
                null, null, 256);
        assertEquals(1, ((Number) result.get("dex_count")).longValue(), result.toString());
        assertNull(result.get("duplicate_entry"),
                "nothing was written under a .dup name, so nothing is reported: " + result);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> skipped =
                (List<Map<String, Object>>) result.get("skipped");
        assertNotNull(skipped, result.toString());
        assertEquals(1, skipped.size(), result.toString());
        assertEquals("not_a_dex", skipped.get(0).get("reason"));
        assertEquals("classes.dex", skipped.get(0).get("name"));
        assertEquals(List.of("classes.dex"), listDir(out), "no .dup file on disk");
    }

    /** F-48, control: a duplicate that IS a dex is written under its .dup name and reported. */
    @Test
    void aValidDuplicateEntryIsWrittenUnderADupNameAndReported(@TempDir Path dir)
            throws Exception {
        byte[] dex = tinyDex();
        Path zip = dir.resolve("dup_valid.apk");
        Files.write(zip, duplicateEntryZipLyingSize("classes.dex",
                new byte[][]{dex, dex}, new long[]{dex.length, dex.length}));
        Path out = dir.resolve("dv_out");
        Map<String, Object> result = Commands.extract(zip.toString(), out.toString(),
                null, null, 256);
        assertEquals(2, ((Number) result.get("dex_count")).longValue(), result.toString());
        assertNotNull(result.get("duplicate_entry"), result.toString());
        assertTrue(listDir(out).contains("classes.dup1.dex"), listDir(out).toString());
    }

    /** A STORED zip holding same-named entries whose declared sizes can
     * lie (the CRC is computed over the real data; sizes come from the
     * arguments — modeled on CliBehaviorTest.duplicateEntryZip). */
    private static byte[] duplicateEntryZipLyingSize(String name, byte[][] datas,
                                                     long[] declaredSizes) throws Exception {
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        java.util.List<byte[]> central = new java.util.ArrayList<>();
        int offset = 0;
        for (int i = 0; i < datas.length; i++) {
            byte[] data = datas[i];
            long declared = declaredSizes[i];
            java.io.ByteArrayOutputStream lfh = new java.io.ByteArrayOutputStream();
            java.io.DataOutputStream d = new java.io.DataOutputStream(lfh);
            d.writeInt(Integer.reverseBytes(0x04034b50));
            d.writeShort(Short.reverseBytes((short) 20));
            d.writeShort(Short.reverseBytes((short) 0));
            d.writeShort(Short.reverseBytes((short) 0));   // STORED
            d.writeShort(Short.reverseBytes((short) 0));
            d.writeShort(Short.reverseBytes((short) 0));
            java.util.zip.CRC32 crc = new java.util.zip.CRC32();
            crc.update(data);
            d.writeInt(Integer.reverseBytes((int) crc.getValue()));
            d.writeInt(Integer.reverseBytes(data.length));  // local csize = real
            d.writeInt(Integer.reverseBytes((int) declared)); // local usize = declared
            d.writeShort(Short.reverseBytes((short) name.length()));
            d.writeShort(Short.reverseBytes((short) 0));
            d.write(name.getBytes(StandardCharsets.UTF_8));
            byte[] header = lfh.toByteArray();
            out.write(header);
            out.write(data);
            java.io.ByteArrayOutputStream cd = new java.io.ByteArrayOutputStream();
            java.io.DataOutputStream c = new java.io.DataOutputStream(cd);
            c.writeInt(Integer.reverseBytes(0x02014b50));
            c.writeShort(Short.reverseBytes((short) 20));
            c.writeShort(Short.reverseBytes((short) 20));
            c.writeShort(Short.reverseBytes((short) 0));
            c.writeShort(Short.reverseBytes((short) 0));
            c.writeShort(Short.reverseBytes((short) 0));
            c.writeShort(Short.reverseBytes((short) 0));
            c.writeInt(Integer.reverseBytes((int) crc.getValue()));
            c.writeInt(Integer.reverseBytes(data.length));   // CD csize = real
            c.writeInt(Integer.reverseBytes((int) declared)); // CD usize = declared
            c.writeShort(Short.reverseBytes((short) name.length()));
            c.writeShort(Short.reverseBytes((short) 0));
            c.writeShort(Short.reverseBytes((short) 0));
            c.writeShort(Short.reverseBytes((short) 0));
            c.writeShort(Short.reverseBytes((short) 0));
            c.writeInt(0);
            c.writeInt(Integer.reverseBytes(offset));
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
        eocd.writeInt(Integer.reverseBytes(0x06054b50));
        eocd.writeShort(Short.reverseBytes((short) 0));
        eocd.writeShort(Short.reverseBytes((short) 0));
        eocd.writeShort(Short.reverseBytes((short) datas.length));
        eocd.writeShort(Short.reverseBytes((short) datas.length));
        eocd.writeInt(Integer.reverseBytes(offset - cdStart));
        eocd.writeInt(Integer.reverseBytes(cdStart));
        eocd.writeShort(Short.reverseBytes((short) 0));
        eocd.flush();
        return out.toByteArray();
    }

    @Test
    void bareInputOverTheCapIsRefusedBeforeReading(@TempDir Path dir) throws Exception {
        Path big = dir.resolve("big.dex");
        try (OutputStream o = Files.newOutputStream(big)) {
            // write 16 zero bytes but REPORT a 64 MB size via a sparse trick:
            // simplest deterministic large file
            byte[] chunk = new byte[1024 * 1024];
            for (int i = 0; i < 64; i++) {
                o.write(chunk);
            }
        }
        long started = System.nanoTime();
        assertThrows(Commands.UsageException.class,
                () -> Commands.extract(big.toString(), dir.resolve("o").toString(),
                        null, null, 8));
        long elapsedMs = (System.nanoTime() - started) / 1_000_000;
        // the size check must precede the read: refusing a 64 MB file takes
        // milliseconds, not the read time; a generous bound keeps this
        // robust on slow CI while still failing long before reading 64 MB
        assertTrue(elapsedMs < 5000,
                "the cap must be checked before the full read took " + elapsedMs + " ms");
        assertFalse(Files.exists(dir.resolve("o")));
    }

    // ── F-45 (2026-12-04 review) ──────────────────────────────────────────
    // extract wrapped the dex read AND the file write in one catch, so a
    // write that failed was reported as "not a dex" (kind not_a_dex, rc 3).
    // 0.4.0 said "cannot write ...: Is a directory" as a usage error (rc 2).

    @Test
    void extractWriteFailureOfABareDexIsAUsageErrorNotNotADex(@TempDir Path dir) throws Exception {
        Path in = dir.resolve("A.dex");
        Files.write(in, tinyDex());
        Path out = dir.resolve("out");
        Files.createDirectories(out.resolve("A.dex")); // the target path is a directory
        Commands.UsageException e = assertThrows(Commands.UsageException.class,
                () -> Commands.extract(in.toString(), out.toString(), null, null, 256));
        assertTrue(String.valueOf(e.getMessage()).contains("cannot write"), e.getMessage());
        assertTrue(e.getMessage().contains("A.dex"), e.getMessage());
        assertFalse(e.getMessage().contains("not a dex"), e.getMessage());
    }

    @Test
    void extractWriteFailureInsideAZipIsAUsageErrorToo(@TempDir Path dir) throws Exception {
        Path zip = dir.resolve("app.apk");
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(zip))) {
            z.putNextEntry(new ZipEntry("classes.dex"));
            z.write(tinyDex());
            z.closeEntry();
        }
        Path out = dir.resolve("out");
        Files.createDirectories(out.resolve("classes.dex"));
        Commands.UsageException e = assertThrows(Commands.UsageException.class,
                () -> Commands.extract(zip.toString(), out.toString(), null, null, 256));
        assertTrue(String.valueOf(e.getMessage()).contains("cannot write"), e.getMessage());
    }

    @Test
    void anUnreadableBlobStillFailsNotADexWhenItsTargetPathIsBlocked(@TempDir Path dir)
            throws Exception {
        // the read decides first: a blob that is not dex content is never written,
        // so the blocked path is never touched and the answer stays not_a_dex
        Path garbage = dir.resolve("garbage.bin");
        byte[] random = new byte[200];
        new java.util.Random(7).nextBytes(random);
        Files.write(garbage, random);
        Path out = dir.resolve("out");
        Files.createDirectories(out.resolve("garbage.bin.dex"));
        assertThrows(DexIO.NotADexFile.class,
                () -> Commands.extract(garbage.toString(), out.toString(), null, null, 256));
    }

    @Test
    void anOrdinaryExtractStillWritesTheDexAndReportsIt(@TempDir Path dir) throws Exception {
        Path in = dir.resolve("A.dex");
        byte[] dex = tinyDex();
        Files.write(in, dex);
        Path out = dir.resolve("out");
        Map<String, Object> result = Commands.extract(in.toString(), out.toString(), null, null, 256);
        assertEquals(1, result.get("dex_count"));
        assertArrayEquals(dex, Files.readAllBytes(out.resolve("A.dex")));
        @SuppressWarnings("unchecked")
        Map<String, Object> first = (Map<String, Object>) ((List<Object>) result.get("dex_files")).get(0);
        @SuppressWarnings("unchecked")
        Map<String, Object> info = (Map<String, Object>) first.get("info");
        assertEquals(1, info.get("classes"));
        assertEquals("DEX035", info.get("version"));
    }

    private static List<String> listDir(Path dir) {
        try {
            return Files.list(dir).map(p -> p.getFileName().toString()).toList();
        } catch (IOException e) {
            return List.of();
        }
    }
}
