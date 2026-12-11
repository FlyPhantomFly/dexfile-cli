package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.builder.ClassBuilder;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.TypeId;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 2026-12-10 review, reproduced against the 0.6.1 jar before the fix:
 *
 * - a truncated 041 container entry aborted the whole extract with rc 4
 *   invalid_dex, after earlier entries had already been written;
 * - a flat entry named like a container part ("classes.dex.part0.dex")
 *   overwrote that part with rc 0 and no warning, and the result listed two
 *   dex_files at the same path;
 * - an entry spelled "sub/../classes.dex" landed on classes.dex and
 *   overwrote it the same way.
 */
class ExtractCollisionTest {

    private static byte[] dexWithClass(String descriptor) {
        return DexIO.write(WriteOptions.defaultOptions()
                        .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                Dex.of(ClassBuilder.build(TypeId.of(descriptor), cb -> cb
                        .withFlags(AccessFlag.PUBLIC)
                        .withSuperclass(TypeId.OBJECT))));
    }

    private static byte[] container(Path dir) throws Exception {
        Path flat = dir.resolve("flat.dex");
        Files.write(flat, ExtractConvertGuardTest.tinyDex());
        Path c = dir.resolve("c.dex");
        Commands.convert(flat.toString(), "041", c.toString(), null, null, false);
        return Files.readAllBytes(c);
    }

    private static Path zip(Path dir, String name, Object... entries) throws Exception {
        Path zip = dir.resolve(name);
        try (ZipOutputStream z = new ZipOutputStream(Files.newOutputStream(zip))) {
            for (int i = 0; i < entries.length; i += 2) {
                z.putNextEntry(new ZipEntry((String) entries[i]));
                z.write((byte[]) entries[i + 1]);
                z.closeEntry();
            }
        }
        return zip;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> result, String key) {
        return (List<Map<String, Object>>) result.get(key);
    }

    /** Every reported path is distinct and exists, one file per reported dex. */
    private static void assertNoOverwrite(Map<String, Object> result, Path out) throws Exception {
        List<Map<String, Object>> files = list(result, "dex_files");
        Set<String> paths = new HashSet<>();
        for (Map<String, Object> f : files) {
            assertTrue(paths.add(Path.of((String) f.get("path")).normalize().toString()),
                    "two dex_files share a path: " + result);
            assertTrue(Files.isRegularFile(Path.of((String) f.get("path"))), f.toString());
        }
        try (var walk = Files.walk(out)) {
            assertEquals(files.size(), walk.filter(Files::isRegularFile).count(),
                    "one file on disk per reported dex: " + result);
        }
    }

    @Test
    void aCorruptContainerEntryIsSkippedAndTheRestIsExtracted(@TempDir Path dir) throws Exception {
        byte[] c = container(dir);
        byte[] good = ExtractConvertGuardTest.tinyDex();
        Path zip = zip(dir, "trunc.apk",
                "classes.dex", good,
                "classes2.dex", Arrays.copyOf(c, c.length / 2));
        Path out = dir.resolve("out");
        Map<String, Object> result = Commands.extract(zip.toString(), out.toString(), null, null, 256);
        assertEquals(1, result.get("dex_count"), result.toString());
        assertArrayEquals(good, Files.readAllBytes(out.resolve("classes.dex")));
        List<Map<String, Object>> skipped = list(result, "skipped");
        assertEquals(1, skipped.size(), result.toString());
        assertEquals("classes2.dex", skipped.get(0).get("name"));
        assertEquals("invalid_dex", skipped.get(0).get("reason"));
        assertTrue(String.valueOf(skipped.get(0).get("error")).contains("Truncated"), result.toString());
    }

    @Test
    void aBareCorruptContainerStillFailsInvalidDex(@TempDir Path dir) throws Exception {
        byte[] c = container(dir);
        Path in = dir.resolve("half.dex");
        Files.write(in, Arrays.copyOf(c, c.length / 2));
        assertThrows(DexIO.InvalidDexFile.class,
                () -> Commands.extract(in.toString(), dir.resolve("o").toString(), null, null, 256));
    }

    @Test
    void anEntryNamedLikeALaterPartIsNotOverwritten(@TempDir Path dir) throws Exception {
        byte[] flat = dexWithClass("Lcom/poc/Flat;");
        Path zip = zip(dir, "early.apk",
                "classes.dex.part0.dex", flat,
                "classes.dex", container(dir));
        Path out = dir.resolve("out");
        Map<String, Object> result = Commands.extract(zip.toString(), out.toString(), null, null, 256);
        assertEquals(2, result.get("dex_count"), result.toString());
        assertArrayEquals(flat, Files.readAllBytes(out.resolve("classes.dex.part0.dex")));
        Map<String, Object> part = list(result, "dex_files").get(1);
        assertEquals("classes.dex.part0.dex", part.get("renamed_from"), result.toString());
        assertNoOverwrite(result, out);
    }

    @Test
    void anEntryNamedLikeAnEarlierPartIsNotOverwritten(@TempDir Path dir) throws Exception {
        byte[] flat = dexWithClass("Lcom/poc/Flat;");
        Path zip = zip(dir, "late.apk",
                "classes.dex", container(dir),
                "classes.dex.part0.dex", flat);
        Path out = dir.resolve("out");
        Map<String, Object> result = Commands.extract(zip.toString(), out.toString(), null, null, 256);
        assertEquals(2, result.get("dex_count"), result.toString());
        assertNoOverwrite(result, out);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> dups = (List<Map<String, Object>>)
                ((Map<String, Object>) result.get("duplicate_entry")).get("entries");
        assertEquals("classes.dex.part0.dex", dups.get(0).get("entry"), result.toString());
        assertArrayEquals(flat, Files.readAllBytes(out.resolve((String) dups.get(0).get("written_as"))));
    }

    @Test
    void aDotDotAliasDoesNotOverwriteTheEntryItNames(@TempDir Path dir) throws Exception {
        byte[] first = dexWithClass("Lcom/poc/First;");
        byte[] second = dexWithClass("Lcom/poc/Second;");
        Path zip = zip(dir, "alias.apk",
                "classes.dex", first,
                "sub/../classes.dex", second);
        Path out = dir.resolve("out");
        Map<String, Object> result = Commands.extract(zip.toString(), out.toString(), null, null, 256);
        assertEquals(2, result.get("dex_count"), result.toString());
        assertArrayEquals(first, Files.readAllBytes(out.resolve("classes.dex")));
        assertNoOverwrite(result, out);
        assertNotNull(result.get("duplicate_entry"), result.toString());
    }

    @Test
    void aDotSlashNameIsNotReportedAsADuplicate(@TempDir Path dir) throws Exception {
        Path zip = zip(dir, "dot.apk", "./classes.dex", ExtractConvertGuardTest.tinyDex());
        Path out = dir.resolve("out");
        Map<String, Object> result = Commands.extract(zip.toString(), out.toString(), null, null, 256);
        assertEquals(1, result.get("dex_count"), result.toString());
        assertNull(result.get("duplicate_entry"), result.toString());
        assertTrue(Files.isRegularFile(out.resolve("classes.dex")));
    }
}
