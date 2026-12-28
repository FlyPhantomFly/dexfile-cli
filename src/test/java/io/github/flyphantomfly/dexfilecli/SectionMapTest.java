package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexConstants;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.ReadOptions;
import com.v7878.dex.WriteOptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The section map report of validate. What counts as bad was taken from an
 * Android 16 phone: it was given each of these damaged files, checksum and
 * signature corrected, and loaded or refused them as the tests say.
 */
class SectionMapTest {

    private static final byte[] RICH = D8Fixture.rich();
    private static final int MAP = DexHeader.s32(RICH, 52);
    private static final int ENTRIES = DexHeader.s32(RICH, MAP);

    private interface Damage {
        void to(byte[] dex);
    }

    /** A dex without call sites or method handles, which the reader could not find without a map. */
    private static byte[] withoutMap() {
        byte[] out = D8Fixture.dex();
        DexHeader.put32(out, 52, 0);
        return out;
    }

    private static byte[] damaged(Damage damage) {
        byte[] out = RICH.clone();
        damage.to(out);
        return out;
    }

    private static void add(byte[] dex, int at, int delta) {
        DexHeader.put32(dex, at, DexHeader.s32(dex, at) + delta);
    }

    private static int entry(int i) {
        return MAP + 4 + 12 * i;
    }

    /** The place in the map of the section of that type. */
    private static int entryOf(int type) {
        for (int i = 0; i < ENTRIES; i++) {
            if (DexHeader.u16(RICH, entry(i)) == type) {
                return entry(i);
            }
        }
        throw new AssertionError("no section " + type);
    }

    private static Map<String, Object> validate(Path dir, byte[] data) throws Exception {
        return Commands.validate(Files.write(dir.resolve("t.dex"), data).toString(), null, null, null);
    }

    /** The bad_map issues, having checked that ok and the map report agree with them. */
    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> problems(Map<String, Object> result) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Object issue : (List<Object>) result.get("issues")) {
            if ("bad_map".equals(((Map<String, Object>) issue).get("kind"))) {
                out.add((Map<String, Object>) issue);
            }
        }
        assertEquals(out.isEmpty(), ((Map<String, Object>) result.get("map")).get("ok"));
        if (!out.isEmpty()) {
            assertEquals(false, result.get("ok"));
        }
        return out;
    }

    /** Asked of the bytes themselves: the reader refuses some of these before validate gets to the map. */
    private static void one(Damage damage, String section, String message) {
        var found = SectionMap.check(damaged(damage), 0, DexVersion.DEX039);
        assertTrue(found.stream().map(i -> (Map<?, ?>) i).anyMatch(i -> i.get("section").equals(section)
                && i.get("message").toString().contains(message)), found.toString());
    }

    /** The reader finds some of these itself; whoever does, the file must not pass. */
    private static boolean passes(Path dir, byte[] dex) throws Exception {
        try {
            return problems(validate(dir, dex)).isEmpty();
        } catch (DexIO.InvalidDexFile e) {
            return false;
        }
    }

    @Test
    void soundDexesPass(@TempDir Path dir) throws Exception {
        assertEquals(20, ENTRIES);
        for (byte[] dex : List.of(RICH, D8Fixture.dex(), Audit20261224Test.oneClassDex("La/B;"))) {
            assertEquals(List.of(), problems(validate(dir, dex)));
        }
    }

    @Test
    void whatThisToolWritesPasses(@TempDir Path dir) throws Exception {
        String in = Files.write(dir.resolve("rich.dex"), RICH).toString();
        for (String to : List.of("039", "040", "041")) {
            Main.run(new String[]{"convert", in, "--to", to, "--out", dir.resolve(to + ".dex").toString()});
        }
        int seen = 0;
        try (var files = Files.list(dir)) {
            for (Path file : files.filter(f -> !f.endsWith("rich.dex")).toList()) {
                assertEquals(List.of(), problems(validate(dir, Files.readAllBytes(file))), file.toString());
                seen++;
            }
        }
        assertTrue(seen >= 3, seen + " files");
    }

    @Test
    void everySectionIsHeldToItsCountPlaceAndPresence(@TempDir Path dir) throws Exception {
        List<String> passed = new ArrayList<>();
        for (int i = 0; i < ENTRIES; i++) {
            int e = entry(i);
            Map<String, byte[]> cases = new TreeMap<>(Map.of(
                    "one more", damaged(d -> add(d, e + 4, 1)),
                    "one less", damaged(d -> add(d, e + 4, -1)),
                    "moved", damaged(d -> add(d, e + 8, 4)),
                    "dropped", damaged(d -> {
                        System.arraycopy(RICH, e + 12, d, e, entry(ENTRIES) - e - 12);
                        java.util.Arrays.fill(d, entry(ENTRIES - 1), entry(ENTRIES), (byte) 0);
                        add(d, MAP, -1);
                    })));
            for (var c : cases.entrySet()) {
                if (passes(dir, c.getValue())) {
                    passed.add(Integer.toHexString(DexHeader.u16(RICH, e)) + " " + c.getKey());
                }
            }
        }
        // the zero byte after the last array reads as one more, empty; the phone loads this one too
        assertEquals(List.of("2005 one more"), passed);
    }

    @Test
    void theMessageNamesTheSection() {
        one(d -> add(d, entryOf(DexConstants.TYPE_CODE_ITEM) + 4, 1), "code_item", "does not read");
        one(d -> add(d, entryOf(DexConstants.TYPE_CODE_ITEM) + 4, -1), "code_item", "there is more before the");
        one(d -> add(d, entryOf(DexConstants.TYPE_CODE_ITEM) + 4, -1), "code_item", "1 offset(s) in class_data");
        one(d -> add(d, entryOf(DexConstants.TYPE_STRING_ID_ITEM) + 4, -1), "string_ids", "the header has");
        one(d -> DexHeader.put32(d, entryOf(DexConstants.TYPE_ANNOTATION_SET_ITEM), 0x1002),
                "annotation_set_ref_list", "more than once");
        one(d -> add(d, entryOf(DexConstants.TYPE_CLASS_DATA_ITEM) + 8, 1 << 20), "class_data",
                "past the end of the file");
        one(d -> add(d, entryOf(DexConstants.TYPE_CLASS_DATA_ITEM) + 8, -0x200), "class_data", "out of order");
    }

    @Test
    void anOffsetIntoTheMiddleOfAnItemIsFound() {
        int strings = DexHeader.s32(RICH, 60);
        one(d -> add(d, strings + 12, 1), "string_data", "1 offset(s) in string_ids");
        int classes = DexHeader.s32(RICH, 100);
        for (int i = 0; i < DexHeader.s32(RICH, 96); i++) {
            int directory = classes + 32 * i + 20;
            if (DexHeader.s32(RICH, directory) != 0) {
                one(d -> add(d, directory, 16), "annotations_directory", "1 offset(s) in class_defs");
                return;
            }
        }
        fail("no annotated class");
    }

    @Test
    void aDexWithoutAMapIsRefusedAndConvertWritesOne(@TempDir Path dir) throws Exception {
        byte[] none = withoutMap();
        var found = problems(validate(dir, none));
        assertEquals(1, found.size(), found.toString());
        assertTrue(found.get(0).get("message").toString().contains("map_off is 0"));
        Path out = dir.resolve("out.dex");
        Commands.convert(Files.write(dir.resolve("none.dex"), none).toString(), "037", out.toString(), null, null, false);
        assertEquals(List.of(), problems(validate(dir, Files.readAllBytes(out))));
    }

    /** ART holds the sections of items to data_off and data_size, but not the map itself. */
    @Test
    void theDataSectionMayEndInsideTheMapButNotBeforeIt(@TempDir Path dir) throws Exception {
        assertTrue(passes(dir, damaged(d -> add(d, 104, -4))));
        int toMap = DexHeader.s32(RICH, 108) + DexHeader.s32(RICH, 104) - MAP;
        one(d -> add(d, 104, -toMap - 40), "annotations_directory", "not inside the header's data section");
    }

    @Test
    void aDexInsideAnotherFileCountsFromItsOwnHeader(@TempDir Path dir) throws Exception {
        for (boolean sound : new boolean[]{true, false}) {
            ByteArrayOutputStream wrapped = new ByteArrayOutputStream();
            wrapped.writeBytes(new byte[40]);
            wrapped.writeBytes(sound ? RICH : withoutMap());
            wrapped.writeBytes("something after it".getBytes());
            assertEquals(sound, problems(validate(dir, wrapped.toByteArray())).isEmpty());
        }
    }

    @Test
    void aBadMapIsNamedByItsDexInAnApkAndAContainer(@TempDir Path dir) throws Exception {
        Path apk = Audit20261224Test.zipOf(dir, "app.apk", new TreeMap<>(Map.of(
                "classes.dex", Audit20261224Test.oneClassDex("La/B;"), "classes2.dex", withoutMap())));
        var found = problems(Commands.validate(apk.toString(), null, null, null));
        assertEquals(List.of("classes2.dex"), found.stream().map(i -> i.get("dex")).toList());

        byte[] container = DexIO.writeDexContainer(WriteOptions.defaultOptions().withDexVersion(DexVersion.DEX041)
                .withTargetApi(36), DexIO.read(D8Fixture.dex()), DexIO.read(Audit20261224Test.oneClassDex("La/B;")));
        assertEquals(List.of(), problems(validate(dir, container)));
        int second = DexHeader.s32(container, 32);
        DexHeader.put32(container, second + 52, 0);
        assertEquals(List.of("part1"), problems(validate(dir, container)).stream().map(i -> i.get("dex")).toList());
    }

    private static byte[] container() {
        return DexIO.writeDexContainer(WriteOptions.defaultOptions().withDexVersion(DexVersion.DEX041)
                .withTargetApi(36), DexIO.read(ReadOptions.defaultOptions().withTargetApi(36), RICH, 0, 0), DexIO.read(Audit20261224Test.oneClassDex("La/B;")));
    }

    /** DXP-7: ART walks a part's sections from its own header ("Section overlap or out-of-order map: 78, 4"). */
    @Test
    void aSectionBeforeItsPartsHeaderIsABadMap(@TempDir Path dir) throws Exception {
        byte[] container = container();
        int second = DexHeader.s32(container, 32);
        int map = DexHeader.s32(container, second + 52); // a container's offsets count from its start
        assertEquals(DexConstants.TYPE_HEADER_ITEM, DexHeader.u16(container, map + 4));
        DexHeader.put32(container, map + 4 + 8, 4);
        var found = problems(validate(dir, container));
        assertEquals(List.of("part1"), found.stream().map(i -> i.get("dex")).distinct().toList());
        assertTrue(found.stream().anyMatch(i -> i.get("section").equals("header")
                && i.get("message").toString().contains("before the dex's header at " + "0x" + Integer.toHexString(second))), found.toString());
    }

    /** As randomDamageNeverEscapes, for the second part of a container, whose header is not at 0. */
    @Test
    void randomDamageToALaterPartNeverEscapes() {
        byte[] sound = container();
        int second = DexHeader.s32(sound, 32);
        int map = DexHeader.s32(sound, second + 52);
        var random = new java.util.Random(20261227);
        for (int i = 0; i < 20_000; i++) {
            byte[] dex = sound.clone();
            for (int k = 0; k < 3; k++) {
                int at = random.nextInt(2) == 0 ? map + random.nextInt(sound.length - map) : second + 40 + random.nextInt(sound.length - second - 40);
                dex[at] = (byte) random.nextInt(256);
            }
            assertNotNull(SectionMap.check(dex, second, DexVersion.DEX041));
        }
    }

    @Test
    void aVersionWithoutAMapIsNotChecked(@TempDir Path dir) throws Exception {
        for (DexVersion version : List.of(DexVersion.DEX009, DexVersion.CDEX001)) {
            byte[] dex = DexIO.write(WriteOptions.defaultOptions().withDexVersion(version)
                    .withTargetApi(version == DexVersion.CDEX001 ? 28 : version.getMaxApi())
                    .withTargetForArt(version == DexVersion.CDEX001), PatchOpsTest.trivialDex());
            String map = validate(dir, dex).get("map").toString();
            assertTrue(map.contains("ok=true, checked=0") && map.contains(version.name()), map);
        }
    }

    /** Bad bytes give issues or a refusal, never an exception or a hang. */
    @Test
    void randomDamageNeverEscapes() {
        var random = new java.util.Random(20261227);
        for (int i = 0; i < 20_000; i++) {
            byte[] dex = RICH.clone();
            for (int k = 0; k < 3; k++) {
                int at = random.nextInt(3) == 0 ? MAP + random.nextInt(RICH.length - MAP) : 40 + random.nextInt(RICH.length - 40);
                dex[at] = (byte) random.nextInt(256);
            }
            assertNotNull(SectionMap.check(dex, 0, DexVersion.DEX039));
        }
    }
}
