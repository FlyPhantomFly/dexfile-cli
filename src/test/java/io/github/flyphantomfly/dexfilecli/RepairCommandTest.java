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

import static org.junit.jupiter.api.Assertions.*;

/** repair, and the header report of validate, over a dex d8 wrote. */
class RepairCommandTest {

    private static final byte[] GOOD = D8Fixture.dex();

    private static Path write(Path dir, String name, byte[] data) throws Exception {
        return Files.write(dir.resolve(name), data);
    }

    private static byte[] with(int offset, int value) {
        byte[] out = GOOD.clone();
        DexHeader.put32(out, offset, value);
        return out;
    }

    /** Repairs *damaged* into a second file and checks the result is *expected*, the input untouched. */
    private static Map<String, Object> repair(Path dir, byte[] damaged, byte[] expected) throws Exception {
        Path in = write(dir, "in.dex", damaged);
        Path out = dir.resolve("out.dex");
        Map<String, Object> result = Commands.repair(in.toString(), out.toString());
        assertArrayEquals(damaged, Files.readAllBytes(in));
        assertArrayEquals(expected, Files.readAllBytes(out));
        return result;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> headerReport(Path file) {
        return (Map<String, Object>) Commands.validate(file.toString(), null, null, null).get("header");
    }

    @Test
    void aWrongChecksumIsRecomputed(@TempDir Path dir) throws Exception {
        assertEquals(List.of("checksum"), repair(dir, with(8, 0x1234), GOOD).get("changed"));
    }

    @Test
    void aWrongSignatureIsRecomputed(@TempDir Path dir) throws Exception {
        assertEquals(List.of("signature"), repair(dir, with(12, 0x1234), GOOD).get("changed"));
    }

    @Test
    void aChangedPayloadIsKept(@TempDir Path dir) throws Exception {
        byte[] damaged = GOOD.clone();
        int at = new String(GOOD, java.nio.charset.StandardCharsets.ISO_8859_1).indexOf("bad ");
        damaged[at] = 'B';
        Path in = write(dir, "in.dex", damaged);
        Map<String, Object> result = Commands.repair(in.toString(), null);
        assertEquals(List.of("checksum", "signature"), result.get("changed"));
        assertEquals(dir.resolve("in.repaired.dex").toString(), result.get("output"));
        byte[] fixed = Files.readAllBytes(dir.resolve("in.repaired.dex"));
        assertArrayEquals(Arrays.copyOfRange(damaged, 32, damaged.length), Arrays.copyOfRange(fixed, 32, fixed.length));
        assertEquals(true, headerReport(dir.resolve("in.repaired.dex")).get("ok"));
    }

    @Test
    void aWrongFileSizeIsTheLengthAgain(@TempDir Path dir) throws Exception {
        for (int size : new int[]{GOOD.length + 16, 0, GOOD.length - 16}) {
            Path in = write(dir, "size.dex", with(32, size));
            if (size != GOOD.length - 16) {
                assertThrows(DexIO.InvalidDexFile.class,
                        () -> Commands.info(in.toString(), null, false, 0, null, false));
            }
            Map<String, Object> result = repair(dir, with(32, size), GOOD);
            assertEquals(List.of("file_size"), result.get("changed"), "file_size " + size);
            assertEquals(true, result.get("reads_back"));
        }
    }

    /** Two real memory dumps had bytes 8 to 51 zeroed, header_size and endian tag included. */
    @Test
    void aWipedHeaderIsRestored(@TempDir Path dir) throws Exception {
        byte[] damaged = GOOD.clone();
        Arrays.fill(damaged, 8, 52, (byte) 0);
        assertEquals(List.of("file_size", "header_size", "checksum", "signature", "endian_tag"),
                repair(dir, damaged, GOOD).get("changed"));
    }

    @Test
    void aGoodDexIsUnchangedHoweverOftenItIsRepaired(@TempDir Path dir) throws Exception {
        assertEquals(List.of(), repair(dir, GOOD, GOOD).get("changed"));
        Path file = write(dir, "same.dex", GOOD);
        Commands.repair(file.toString(), file.toString());
        Commands.repair(file.toString(), file.toString());
        assertArrayEquals(GOOD, Files.readAllBytes(file));
    }

    /** A real carved dump: a whole 300-byte dex, then 482,628 bytes of something else. */
    @Test
    void bytesAfterAWholeDexDoNotBecomePartOfIt(@TempDir Path dir) throws Exception {
        byte[] trailing = Arrays.copyOf(GOOD, GOOD.length + 4096);
        Arrays.fill(trailing, GOOD.length, trailing.length, (byte) 0xAA);
        Map<String, Object> result = repair(dir, trailing, trailing);
        assertEquals(List.of(), result.get("changed"));
        assertTrue(result.get("warnings").toString().contains("4096 bytes follow the dex"), result.toString());
    }

    @Test
    void aDumpCutShortIsWrittenAndSaidNotToRead(@TempDir Path dir) throws Exception {
        Path in = write(dir, "cut.dex", Arrays.copyOf(GOOD, 600));
        Map<String, Object> result = Commands.repair(in.toString(), null);
        assertEquals(false, result.get("reads_back"));
        assertNotNull(result.get("read_error"));
        assertTrue(Files.exists(dir.resolve("cut.repaired.dex")));
    }

    @Test
    void theMilestoneHeadersAreRepairedToo(@TempDir Path dir) throws Exception {
        for (DexVersion version : List.of(DexVersion.DEX007, DexVersion.DEX009, DexVersion.DEX012, DexVersion.DEX013)) {
            byte[] good = MilestoneTest.build(version);
            byte[] damaged = good.clone();
            Arrays.fill(damaged, 8, 40, (byte) 0);
            repair(dir, damaged, good);
        }
    }

    @Test
    void whatIsNotAFlatDexIsRefusedAndNothingIsWritten(@TempDir Path dir) throws Exception {
        String out = dir.resolve("none.dex").toString();
        byte[] text = "not a dex, long enough to hold a header".repeat(8).getBytes();
        assertThrows(DexIO.NotADexFile.class,
                () -> Commands.repair(write(dir, "t.dex", text).toString(), out));
        assertThrows(DexIO.InvalidDexFile.class,
                () -> Commands.repair(write(dir, "s.dex", Arrays.copyOf(GOOD, 64)).toString(), out));
        assertThrows(DexIO.InvalidDexFile.class,
                () -> Commands.repair(write(dir, "h.dex", with(36, 0x200)).toString(), out));
        assertThrows(Commands.UsageException.class,
                () -> Commands.repair(dir.resolve("absent.dex").toString(), out));
        for (DexVersion version : List.of(DexVersion.DEX041, DexVersion.CDEX001)) {
            byte[] other = DexIO.write(WriteOptions.defaultOptions().withDexVersion(version)
                    .withTargetApi(35), PatchOpsTest.trivialDex());
            var e = assertThrows(Commands.UsageException.class,
                    () -> Commands.repair(write(dir, "o.dex", other).toString(), out));
            assertTrue(e.getMessage().contains(version.name()), e.getMessage());
        }
        assertFalse(Files.exists(Path.of(out)));
    }

    @Test
    void validateReportsAStaleHeaderWithoutFailing(@TempDir Path dir) throws Exception {
        assertEquals(true, headerReport(write(dir, "good.dex", GOOD)).get("ok"));
        Path stale = write(dir, "stale.dex", with(8, 0x1234));
        assertEquals(true, Commands.validate(stale.toString(), null, null, null).get("ok"));
        Map<String, Object> header = headerReport(stale);
        assertEquals(false, header.get("ok"));
        assertEquals(List.of(Json.obj("field", "checksum", "stored", "00001234", "computed",
                DexHeader.hex(DexHeader.s32(GOOD, 8)))), header.get("mismatches"));
        String size = headerReport(write(dir, "small.dex", with(32, GOOD.length - 16))).get("mismatches").toString();
        assertTrue(size.contains("field=file_size, stored=" + (GOOD.length - 16) + ", computed=" + GOOD.length), size);
    }

    @Test
    void validateNamesTheDexOfAnApkWhoseHeaderIsStale(@TempDir Path dir) throws Exception {
        Path apk = Audit20261224Test.zipOf(dir, "app.apk", new java.util.TreeMap<>(Map.of(
                "classes.dex", GOOD, "classes2.dex", with12(Audit20261224Test.oneClassDex("La/B;")))));
        Map<String, Object> header = headerReport(apk);
        assertEquals(2, header.get("checked"));
        assertTrue(header.get("mismatches").toString().contains("dex=classes2.dex"), header.toString());
        assertFalse(header.get("mismatches").toString().contains("dex=classes.dex"), header.toString());
    }

    private static byte[] with12(byte[] dex) {
        dex[12] ^= 1;
        return dex;
    }

    @Test
    void everyPartOfAContainerIsCheckedAtItsOwnHeader(@TempDir Path dir) throws Exception {
        byte[] container = DexIO.writeDexContainer(WriteOptions.defaultOptions().withDexVersion(DexVersion.DEX041)
                        .withTargetApi(35), DexIO.read(Audit20261224Test.oneClassDex("La/A;")),
                DexIO.read(Audit20261224Test.oneClassDex("La/B;")));
        assertEquals(Json.obj("ok", true, "checked", 2, "mismatches", List.of()),
                headerReport(write(dir, "c.dex", container)));
        container[DexHeader.s32(container, 32) + 8] ^= 1; // the second header's checksum
        String rows = headerReport(write(dir, "c.dex", container)).get("mismatches").toString();
        assertTrue(rows.contains("field=checksum") && rows.contains("dex=part1"), rows);
        assertFalse(rows.contains("part0"), rows);
    }

    @Test
    void infoTellsCodeFromACarrier(@TempDir Path dir) throws Exception {
        assertEquals(false, shape(write(dir, "a.dex", GOOD)).get("carrier"));
        // one class and over 1 MiB behind it
        Map<String, Object> shell = shape(write(dir, "b.dex", Arrays.copyOf(GOOD, 3 << 20)));
        assertEquals(true, shell.get("carrier"));
        assertEquals("3.0 MiB per class, over 1 MiB", shell.get("reason"));
        assertEquals(false, InfoCommand.shape(1 << 20, 1).get("carrier"));
        assertEquals("declares no classes", InfoCommand.shape(5000, 0).get("reason"));
        assertEquals(true, InfoCommand.shape(5000, 0).get("carrier"));
    }

    /** Every part but the last has file_size 120, and the last counts the data of them all. */
    @Test
    void aContainerIsJudgedWhole(@TempDir Path dir) throws Exception {
        byte[] container = DexIO.writeDexContainer(WriteOptions.defaultOptions().withDexVersion(DexVersion.DEX041)
                .withTargetApi(35), DexIO.read(GOOD), DexIO.read(Audit20261224Test.oneClassDex("La/B;")));
        Path file = write(dir, "c.dex", container);
        assertEquals(InfoCommand.shape(container.length, 2), shape(file));
        assertFalse(Commands.info(file.toString(), null, false, 0, null, false).get("parts").toString()
                .contains("shape"));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> shape(Path file) {
        return (Map<String, Object>) Commands.info(file.toString(), null, false, 0, null, false).get("shape");
    }
}
