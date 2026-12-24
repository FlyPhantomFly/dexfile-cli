package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.builder.ClassBuilder;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.MethodId;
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

    /** Two classes, one calling a method on the other: a plain instruction reference. */
    static byte[] twoClassDexWhereOneCallsTheOther() {
        TypeId target = TypeId.of("Lx/Target;");
        ClassDef targetClass = ClassBuilder.build(target, cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("hit", ProtoId.of(TypeId.V),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 1,
                        code -> code.return_void()));
        ClassDef caller = ClassBuilder.build(TypeId.of("Lx/Caller;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("call", ProtoId.of(TypeId.V),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 1,
                        code -> code
                                .invoke(com.v7878.dex.builder.CodeBuilder.InvokeKind.STATIC,
                                        MethodId.of(target, "hit", ProtoId.of(TypeId.V)))
                                .return_void()));
        return DexIO.write(WriteOptions.defaultOptions().withDexVersion(DexVersion.DEX035),
                Dex.of(targetClass, caller));
    }

    /**
     * One method whose only mention of NoSuchFieldError is a catch handler.
     *
     * <p>No instruction names the type, so walking instructions alone found nothing.
     */
    static byte[] dexWithACatch() {
        TypeId caught = TypeId.of("Ljava/lang/NoSuchFieldError;");
        ClassDef c = ClassBuilder.build(TypeId.of("Lc/Guarded;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("m", ProtoId.of(TypeId.V),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 1, code -> {
                            Object start = com.v7878.dex.builder.CodeBuilder.new_label();
                            Object end = com.v7878.dex.builder.CodeBuilder.new_label();
                            Object handler = com.v7878.dex.builder.CodeBuilder.new_label();
                            code.try_catch(start, end, caught, handler)
                                    .label(start)
                                    // a nop cannot throw, so the writer prunes a
                                    // range that holds only one: new-instance can
                                    .new_instance(0, TypeId.of("Ljava/lang/Object;"))
                                    .label(end)
                                    .return_void()
                                    .label(handler)
                                    .return_void();
                        }));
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
    void anEntryNameTooLongForTheFilesystemIsSkippedNotFatal(@TempDir Path dir) throws Exception {
        // a 300-character asset name: the write fails, not the folder creation,
        // and it used to abort before classes.dex was reached
        String longName = "assets/" + "a".repeat(300) + ".dex";
        Path apk = dir.resolve("long.apk");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(apk))) {
            for (Object[] e : new Object[][]{
                    {longName, oneClassDex("Ll/Long;")},
                    {"classes.dex", oneClassDex("Ll/One;")}}) {
                zos.putNextEntry(new ZipEntry((String) e[0]));
                zos.write((byte[]) e[1]);
                zos.closeEntry();
            }
        }

        Map<String, Object> out = ExtractCommand.extract(apk.toString(),
                dir.resolve("o").toString(), null, null, null);

        assertEquals(1, out.get("dex_count"), "classes.dex must still be extracted: " + out);
        assertTrue(Files.isRegularFile(dir.resolve("o").resolve("classes.dex")));
        assertTrue(String.valueOf(out.get("skipped")).contains("cannot_write"),
                "the long name must be reported: " + out.get("skipped"));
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

    /**
     * Point one string_ids entry at nothing.
     *
     * <p>The header stays valid, so the dex opens: only reading that item
     * fails, which is the whole point — a header the reader validates up front
     * would be refused at open time and never reach the lazy path.
     */
    static byte[] withABadStringIdsItem(byte[] dex) {
        byte[] out = dex.clone();
        int stringIdsOff = (out[0x3c] & 0xFF) | ((out[0x3d] & 0xFF) << 8)
                | ((out[0x3e] & 0xFF) << 16) | ((out[0x3f] & 0xFF) << 24);
        int item = stringIdsOff + 3 * 4; // string_ids[3], as the audit's fixture had it
        out[item] = (byte) 0xF0;
        out[item + 1] = (byte) 0xFF;
        out[item + 2] = (byte) 0xFF;
        out[item + 3] = 0x7F;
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
            zos.write(withABadStringIdsItem(oneClassDex("Lbad/Two;")));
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

    // ── Low 7: a zip is not a single dex ─────────────────────────────────

    @Test
    void infoRefusesAnApkAndNamesExtract(@TempDir Path dir) throws Exception {
        // stored (uncompressed) entries put dex bytes in the file verbatim, so
        // the magic scan used to find the first one and answer as if that dex
        // were the whole file
        Path apk = dir.resolve("stored.apk");
        try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(apk))) {
            for (Object[] e : new Object[][]{
                    {"classes.dex", oneClassDex("Ls/One;")},
                    {"classes2.dex", oneClassDex("Ls/Two;")}}) {
                byte[] bytes = (byte[]) e[1];
                ZipEntry entry = new ZipEntry((String) e[0]);
                entry.setMethod(ZipEntry.STORED);
                entry.setSize(bytes.length);
                entry.setCompressedSize(bytes.length);
                java.util.zip.CRC32 crc = new java.util.zip.CRC32();
                crc.update(bytes);
                entry.setCrc(crc.getValue());
                zos.putNextEntry(entry);
                zos.write(bytes);
                zos.closeEntry();
            }
        }
        Commands.UsageException e = assertThrows(Commands.UsageException.class,
                () -> InfoCommand.info(apk.toString(), null, false, 100, null, false));
        assertTrue(e.getMessage().contains("extract"), e.getMessage());
    }

    @Test
    void infoStillReadsAPlainDex(@TempDir Path dir) throws Exception {
        Path dex = dir.resolve("one.dex");
        Files.write(dex, oneClassDex("Lp/One;"));
        assertDoesNotThrow(() -> InfoCommand.info(dex.toString(), null, false, 100, null, false));
    }

    // ── Low 8: an unpaired surrogate must survive the JSON ───────────────

    @Test
    void anUnpairedSurrogateIsEscapedNotReplaced() {
        String high = "a\ud800b";
        String low = "a\udc00b";
        assertEquals("\"a\\ud800b\"", Json.encode(high));
        assertEquals("\"a\\udc00b\"", Json.encode(low));
        // two different strings must not print the same
        assertFalse(Json.encode(high).equals(Json.encode(low)));
    }

    @Test
    void aProperSurrogatePairIsStillWrittenAsItself() {
        String emoji = "a\ud83d\ude00b"; // U+1F600
        assertEquals("\"" + emoji + "\"", Json.encode(emoji));
    }

    // ── Low 12: patch must follow a symlink, not replace it ──────────────

    @Test
    void patchInPlaceFollowsASymlink(@TempDir Path dir) throws Exception {
        Path real = dir.resolve("real.dex");
        Files.write(real, oneClassDex("Lsym/One;"));
        Path link = dir.resolve("link.dex");
        try {
            Files.createSymbolicLink(link, real);
        } catch (UnsupportedOperationException | java.io.IOException e) {
            org.junit.jupiter.api.Assumptions.abort("this filesystem has no symlinks");
            return;
        }
        byte[] before = Files.readAllBytes(real);

        String ops = "[{\"op\":\"rename\",\"target\":\"class\",\"class\":\"sym.One\","
                + "\"new_name\":\"sym.Renamed\"}]";
        Path opsFile = dir.resolve("ops.json");
        Files.writeString(opsFile, ops);
        PatchCommand.patch(link.toString(), opsFile.toString(), null, null, null, false, false);

        assertTrue(Files.isSymbolicLink(link), "the link must still be a link");
        assertFalse(java.util.Arrays.equals(before, Files.readAllBytes(real)),
                "the file the link names must be the one that was patched");
    }

    // ── Low 13: a comment above a .method block ──────────────────────────

    @Test
    void aCommentAboveAMethodHeaderDoesNotMakeItAFragment() {
        String block = "# written by hand\n"
                + "# second comment line\n"
                + ".method public static m()V\n"
                + "    .registers 1\n"
                + "    return-void\n"
                + ".end method";
        String stripped = OpRewriter.dropLeadingComments(block.strip());
        assertTrue(stripped.startsWith(".method "),
                "the block must be recognised as a full method: " + stripped);
    }

    @Test
    void aBareFragmentIsStillABareFragment() {
        String fragment = "    .registers 1\n    return-void";
        assertEquals(fragment.stripLeading(),
                OpRewriter.dropLeadingComments(fragment.strip()).stripLeading());
        assertFalse(OpRewriter.dropLeadingComments(fragment.strip()).startsWith(".method"));
    }

    @Test
    void commentsOnlyIsEmpty() {
        assertEquals("", OpRewriter.dropLeadingComments("# nothing but a comment"));
    }

    // ── Low 14: the slash spelling of a class name ───────────────────────

    @Test
    void aSlashSpelledClassNameNamesTheSameClass() {
        assertEquals("t.If", DexOutput.dottedName("t/If"));
        assertEquals("t.If", DexOutput.dottedName("Lt/If;"));
        assertEquals("t.If", DexOutput.dottedName("t.If"));
        // a descriptor keeps its slashes: it is not a bare name
        assertEquals("[Lt/If;", DexOutput.dottedName("[Lt/If;"));
    }

    @Test
    void xrefsFindsAClassNamedWithSlashes(@TempDir Path dir) throws Exception {
        Path dex = dir.resolve("x.dex");
        Files.write(dex, twoClassDexWhereOneCallsTheOther());
        Map<String, Object> slash = XrefsCommand.xrefs(dex.toString(),
                XrefsCommand.query("x/Target", null, null, null, null), 100, null, null);
        Map<String, Object> dotted = XrefsCommand.xrefs(dex.toString(),
                XrefsCommand.query("x.Target", null, null, null, null), 100, null, null);
        assertEquals(dotted.get("total"), slash.get("total"), "both spellings name one class");
        assertTrue(((Number) slash.get("total")).intValue() > 0, "the call must be found: " + slash);
    }

    // ── Low 11: catch handlers are references too ────────────────────────

    @Test
    void xrefsListsACatchHandlersExceptionType(@TempDir Path dir) throws Exception {
        Path dex = dir.resolve("c.dex");
        Files.write(dex, dexWithACatch());
        Map<String, Object> out = XrefsCommand.xrefs(dex.toString(),
                XrefsCommand.query("java.lang.NoSuchFieldError", null, null, null, null),
                100, null, null);
        assertTrue(((Number) out.get("total")).intValue() > 0,
                "a class caught but never named by an instruction gave 0: " + out);
        @SuppressWarnings("unchecked")
        List<Object> refs = (List<Object>) out.get("refs");
        assertTrue(refs.toString().contains(".catch"), refs.toString());
    }

    // ── Low 15: a missing file must say so ───────────────────────────────

    @Test
    void aMissingFileSaysNoSuchFile(@TempDir Path dir) {
        Commands.UsageException e = assertThrows(Commands.UsageException.class,
                () -> DexInput.readFile(dir.resolve("nofile.dex").toString()));
        // before: "cannot read 'nofile.dex': nofile.dex"
        assertTrue(e.getMessage().contains("no such file"), e.getMessage());
    }

    @Test
    void aFolderGivenAsAFileSaysSomethingUseful(@TempDir Path dir) {
        Commands.UsageException e = assertThrows(Commands.UsageException.class,
                () -> DexInput.readFile(dir.toString()));
        assertFalse(e.getMessage().endsWith(": " + dir),
                "the message must say what went wrong, not repeat the path: " + e.getMessage());
    }

    // ── Low 6: a container's parts must not all answer to the entry name ──

    @Test
    void addClassNamingAnEntryLandsInOnePartOfAContainerOnly(@TempDir Path dir) throws Exception {
        // classes.dex is a two-part 041 container: both parts carry the entry's
        // name, so "dex": "classes.dex" used to match both (matched: 2) and the
        // class was written twice — validate then reported duplicate_class
        byte[] container = ApkReadsTest.container(ApkReadsTest.API, ApkReadsTest.USER);
        Path apk = zipOf(dir, "c2.apk", Map.of("classes.dex", container));

        Path ops = dir.resolve("ac.json");
        Files.writeString(ops, """
                [{"op":"add-class","dex":"classes.dex","smali":".class public Lp/Added;\\n\
                .super Ljava/lang/Object;\\n.method public static m()V\\n.registers 1\\n\
                return-void\\n.end method\\n"}]
                """.replace("\n", "").replace("\\n", "\n"));

        Map<String, Object> out = PatchCommand.patch(apk.toString(), ops.toString(),
                dir.resolve("o").toString(), null, null, false, false);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> opResults = (List<Map<String, Object>>) out.get("ops");
        assertEquals(1, ((Number) opResults.get(0).get("matched")).intValue(),
                "the class belongs in one part, not every part: " + opResults);
    }

    // ── Low 9: code added naming a class the same ops file renames ────────

    @Test
    void addedSmaliNamingARenamedClassIsReported(@TempDir Path dir) throws Exception {
        Path dex = dir.resolve("r.dex");
        Files.write(dex, oneClassDex("Lt/Gone;"));

        // rename t.Gone away, and add a class whose body still calls it
        Path ops = dir.resolve("ops.json");
        Files.writeString(ops,
                "[{\"op\":\"rename\",\"target\":\"class\",\"class\":\"t.Gone\","
                + "\"new_name\":\"t.Renamed\"},"
                + "{\"op\":\"add-class\",\"smali\":\".class public Lt/New;\\n"
                + ".super Ljava/lang/Object;\\n"
                + ".method public static call()V\\n"
                + "    .registers 1\\n"
                + "    invoke-static {}, Lt/Gone;->m()V\\n"
                + "    return-void\\n"
                + ".end method\\n\"}]");

        Map<String, Object> out = PatchCommand.patch(dex.toString(), ops.toString(),
                dir.resolve("out.dex").toString(), null, null, false, false);

        // before: exit 0, no note, and the added code called a class that is gone
        Object stale = out.get("references_to_renamed_classes");
        assertNotNull(stale, "the dangling reference must be reported: " + out);
        assertTrue(stale.toString().contains("t.Gone"), stale.toString());
        assertTrue(stale.toString().contains("t.Renamed"), stale.toString());
    }

    @Test
    void aRenameWithNoAddedCodeReportsNothing(@TempDir Path dir) throws Exception {
        Path dex = dir.resolve("r2.dex");
        Files.write(dex, oneClassDex("Lt/Gone;"));
        Path ops = dir.resolve("ops2.json");
        Files.writeString(ops, "[{\"op\":\"rename\",\"target\":\"class\","
                + "\"class\":\"t.Gone\",\"new_name\":\"t.Renamed\"}]");
        Map<String, Object> out = PatchCommand.patch(dex.toString(), ops.toString(),
                dir.resolve("out2.dex").toString(), null, null, false, false);
        assertFalse(out.containsKey("references_to_renamed_classes"), out.toString());
    }
}
