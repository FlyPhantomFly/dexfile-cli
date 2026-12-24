package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.builder.ClassBuilder;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.TypeId;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Regression tests for the 2026-12-24 audit of 0.8.3.
 *
 * <p>Each test fails on the code as it stood before that audit's fixes.
 */
class Audit20261224Test {

    /** A smallest readable dex holding one class. */
    static byte[] oneClassDex(String type) {
        ClassDef c = ClassBuilder.build(TypeId.of(type), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("m", ProtoId.of(TypeId.V),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 1,
                        code -> code.return_void()));
        return DexIO.write(WriteOptions.defaultOptions().withDexVersion(DexVersion.DEX035), Dex.of(c));
    }

    static Path zipOf(Path dir, String name, Map<String, byte[]> entries) throws Exception {
        Path apk = dir.resolve(name);
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(apk))) {
            for (Map.Entry<String, byte[]> e : entries.entrySet()) {
                zos.putNextEntry(new ZipEntry(e.getKey()));
                zos.write(e.getValue());
                zos.closeEntry();
            }
        }
        return apk;
    }

    // ── Medium 1: the fake "encrypted" flag ──────────────────────────────

    /** Set bit 0 of the general-purpose flags in every zip header, as packers do. */
    static void setEncryptedBit(Path zip) throws Exception {
        byte[] data = Files.readAllBytes(zip);
        for (int i = 0; i + 4 <= data.length; i++) {
            int sig = (data[i] & 0xFF) | ((data[i + 1] & 0xFF) << 8)
                    | ((data[i + 2] & 0xFF) << 16) | ((data[i + 3] & 0xFF) << 24);
            int at;
            if (sig == 0x04034b50) {
                at = i + 6;
            } else if (sig == 0x02014b50) {
                at = i + 8;
            } else {
                continue;
            }
            if (at + 2 <= data.length) {
                data[at] = (byte) (data[at] | 0x01);
            }
        }
        Files.write(zip, data);
    }

    @Test
    void anApkFlaggedEncryptedIsStillRead(@TempDir Path dir) throws Exception {
        Path apk = zipOf(dir, "enc.apk", Map.of(
                "classes.dex", oneClassDex("Lenc/One;"),
                "classes2.dex", oneClassDex("Lenc/Two;")));
        setEncryptedBit(apk);

        // the flag really does stop the stock reader
        assertThrows(java.io.IOException.class, () -> {
            try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(apk.toFile())) {
                zf.entries();
            }
        }, "the fixture must carry the flag, or this test proves nothing");

        List<DexInput.DexUnit> units =
                DexInput.load(apk.toString(), null, null, false, new java.util.ArrayList<>());
        assertEquals(2, units.size(), "both dexes must be read past the flag");
    }

    @Test
    void extractSaysItClearedTheEncryptedFlag(@TempDir Path dir) throws Exception {
        Path apk = zipOf(dir, "enc.apk", Map.of("classes.dex", oneClassDex("Lenc/One;")));
        setEncryptedBit(apk);

        Map<String, Object> out = ExtractCommand.extract(apk.toString(),
                dir.resolve("o").toString(), null, null, null);
        assertEquals(1, out.get("dex_count"));
        Object notes = out.get("notes");
        assertNotNull(notes, "the workaround must be reported, not silent");
        assertTrue(notes.toString().contains("encrypted"), notes.toString());
    }

    @Test
    void aGenuinelyBrokenZipStillFails(@TempDir Path dir) throws Exception {
        // the workaround must not turn real damage into a silent success
        Path broken = dir.resolve("broken.apk");
        Files.write(broken, "PK\u0003\u0004 and then nothing that parses".getBytes(StandardCharsets.US_ASCII));
        assertThrows(RuntimeException.class, () ->
                DexInput.load(broken.toString(), null, null, false, new java.util.ArrayList<>()));
    }

    // ── Medium 2: one badly named entry must not stop the extract ────────

    @Test
    void anEntryWhoseNameCannotBecomeAFolderIsSkippedNotFatal(@TempDir Path dir) throws Exception {
        // "classes.dex/x.dex" needs classes.dex to be a folder, but it is a file
        Path apk = zipOf(dir, "pre.apk", new java.util.LinkedHashMap<>(Map.of(
                "classes.dex", oneClassDex("Lpre/One;"))));
        // rebuild in a fixed order: the bad name must come before classes2.dex
        apk = dir.resolve("pre2.apk");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(apk))) {
            for (Object[] e : new Object[][]{
                    {"classes.dex", oneClassDex("Lpre/One;")},
                    {"classes.dex/x.dex", oneClassDex("Lpre/Bad;")},
                    {"classes2.dex", oneClassDex("Lpre/Two;")}}) {
                zos.putNextEntry(new ZipEntry((String) e[0]));
                zos.write((byte[]) e[1]);
                zos.closeEntry();
            }
        }

        Map<String, Object> out = ExtractCommand.extract(apk.toString(),
                dir.resolve("o").toString(), null, null, null);

        // before the fix this threw a UsageException naming only a path, and
        // classes2.dex was never written
        assertEquals(2, out.get("dex_count"), "both real dexes must be extracted: " + out);
        assertTrue(Files.isRegularFile(dir.resolve("o").resolve("classes2.dex")));
        assertTrue(String.valueOf(out.get("skipped")).contains("cannot_write"),
                "the bad entry must be reported: " + out.get("skipped"));
    }

    @Test
    void anUnwritableOutputFolderIsStillAHardError(@TempDir Path dir) throws Exception {
        Path apk = zipOf(dir, "a.apk", Map.of("classes.dex", oneClassDex("Lx/One;")));
        // a file where the output folder should go: the folder cannot be created,
        // and no entry could be written, so this stays a hard error rather than
        // every entry being reported as skipped
        Path blocked = dir.resolve("blocked");
        Files.write(blocked, new byte[]{1});
        assertThrows(Commands.UsageException.class, () ->
                ExtractCommand.extract(apk.toString(), blocked.toString(), null, null, null));
    }

    @Test
    void aFailedExtractLeavesNoOutputFolderBehind(@TempDir Path dir) throws Exception {
        // the folder is made by the first write, so a refused input creates none
        Path garbage = dir.resolve("garbage.bin");
        Files.write(garbage, new byte[64]);
        Path out = dir.resolve("never");
        assertThrows(RuntimeException.class, () ->
                ExtractCommand.extract(garbage.toString(), out.toString(), null, null, null));
        assertFalse(Files.exists(out), "a failed extract must not leave an empty folder");
    }

    // ── Medium 3 + 4: a wrapper holding several dexes ────────────────────

    /** A vdex-like wrapper: a header, then whole dexes one after another. */
    static byte[] wrap(byte[]... dexes) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes("vdex019\0".getBytes(StandardCharsets.US_ASCII));
        out.writeBytes(new byte[0x28]); // pad to a plausible header length
        for (byte[] d : dexes) {
            out.writeBytes(d);
        }
        return out.toByteArray();
    }

    @Test
    void everyDexInAWrapperIsFound(@TempDir Path dir) throws Exception {
        byte[] one = oneClassDex("Lw/One;");
        byte[] two = oneClassDex("Lw/Two;");
        byte[] three = oneClassDex("Lw/Three;");
        byte[] data = wrap(one, two, three);

        List<DexInput.Blob> blobs = DexInput.wrappedBlobs(data, null, null, false);
        assertEquals(3, blobs.size(), "the scan must report every dex, not just the first");
        assertEquals(0x30, blobs.get(0).offset());
        assertEquals(one.length, blobs.get(0).fileSize());
        assertEquals(0x30 + one.length, blobs.get(1).offset());
        assertEquals(0x30 + one.length + two.length, blobs.get(2).offset());
        assertEquals(three.length, blobs.get(2).fileSize());
    }

    @Test
    void theRealVdexHoldsMoreThanOneDex() throws Exception {
        Path vdex = Path.of("tests/boot-framework.vdex");
        org.junit.jupiter.api.Assumptions.assumeTrue(Files.isRegularFile(vdex),
                "tests/boot-framework.vdex is not in this checkout");
        byte[] data = Files.readAllBytes(vdex);
        List<DexInput.Blob> blobs = DexInput.wrappedBlobs(data, null, null, false);
        assertTrue(blobs.size() > 1,
                "the audit found three cdexes in this file, the scan reported " + blobs.size());
    }

    @Test
    void extractWritesARealDexFromAWrapperNotACopyOfTheInput(@TempDir Path dir) throws Exception {
        byte[] one = oneClassDex("Lw/One;");
        byte[] two = oneClassDex("Lw/Two;");
        Path wrapped = dir.resolve("w.vdex");
        Files.write(wrapped, wrap(one, two));

        Map<String, Object> out = ExtractCommand.extract(wrapped.toString(),
                dir.resolve("o").toString(), null, null, null);

        @SuppressWarnings("unchecked")
        List<Object> written = (List<Object>) out.get("dex_files");
        assertEquals(2, written.size(), "both wrapped dexes must be written: " + out);
        for (Object entry : written) {
            @SuppressWarnings("unchecked")
            Map<String, Object> info = (Map<String, Object>) entry;
            Path path = Path.of(String.valueOf(info.get("path")));
            byte[] got = Files.readAllBytes(path);
            // before the fix this was the whole wrapper, magic "vdex019"
            assertEquals('d', got[0] & 0xFF, "written file must start with a dex magic: " + path);
            assertTrue(got.length == one.length || got.length == two.length,
                    path + " is " + got.length + " bytes, not one dex's own file_size");
            // and it must read as a dex on its own
            assertDoesNotThrow(() -> DexInput.readAny(got, null, null, false), path.toString());
        }
    }

    // ── Medium 5: one unreadable string table ───────────────────────────

    /** Break string_ids_off so the table only fails when something reads it. */
    static byte[] withBrokenStringIds(byte[] dex) {
        byte[] out = dex.clone();
        // header_item.string_ids_off sits at 0x3c
        int at = 0x3c;
        out[at] = (byte) 0xF0;
        out[at + 1] = (byte) 0xFF;
        out[at + 2] = (byte) 0xFF;
        out[at + 3] = 0x0F;
        return out;
    }

    @Test
    void oneDexWithABadStringTableIsSkippedNotFatal(@TempDir Path dir) throws Exception {
        Path apk = dir.resolve("badstr.apk");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(apk))) {
            zos.putNextEntry(new ZipEntry("classes.dex"));
            zos.write(oneClassDex("Lok/One;"));
            zos.closeEntry();
            zos.putNextEntry(new ZipEntry("classes2.dex"));
            zos.write(withBrokenStringIds(oneClassDex("Lbad/Two;")));
            zos.closeEntry();
        }

        List<Object> skipped = new java.util.ArrayList<>();
        List<DexInput.DexUnit> units = DexInput.load(apk.toString(), null, null, false, skipped);

        // before the fix the bad table threw out of the visitor, past the
        // per-entry catch, and strings/xrefs/methods lost classes.dex too
        assertEquals(1, units.size(), "the good dex must still be returned");
        assertEquals("classes.dex", units.get(0).entry());
        assertFalse(skipped.isEmpty(), "the bad entry must be reported in skipped");
        assertTrue(skipped.toString().contains("classes2.dex"), skipped.toString());

        // and walking the strings of what came back must not throw
        assertDoesNotThrow(() -> units.get(0).rr().cache().getStrings().size());
    }
}
