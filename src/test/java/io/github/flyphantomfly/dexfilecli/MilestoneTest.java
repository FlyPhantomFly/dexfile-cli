package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.Opcode;
import com.v7878.dex.ReadOptions;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.builder.ClassBuilder;
import com.v7878.dex.builder.CodeBuilder;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.TypeId;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Milestone dexes: reading/writing dex007/dex009/dex012/dex013, same-version
 * round-trips, and the modern conversion path through LegacyRewriter.
 */
class MilestoneTest {

    private static byte[] build(DexVersion version) {
        int api = version.getMaxApi();
        int flags = AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value();
        ClassDef cls = ClassBuilder.build(TypeId.of("Ltest/M;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("m", ProtoId.of(TypeId.V), flags, 0, CodeBuilder::return_void));
        WriteOptions wo = WriteOptions.defaultOptions()
                .withDexVersion(version)
                .withTargetApi(api)
                .withTargetForArt(false)
                .withOdexInstructions(true);
        return DexIO.write(wo, Dex.of(cls));
    }

    private static Map<?, ?> info(String path) {
        return Commands.info(path, null, false, 100, null, false);
    }

    private static int classes(Map<?, ?> info) {
        return (Integer) ((Map<?, ?>) info.get("counts")).get("classes");
    }

    @Test
    void parseVersionAcceptsMilestones() {
        assertEquals(DexVersion.DEX007, Commands.parseVersion("007"));
        assertEquals(DexVersion.DEX009, Commands.parseVersion("009"));
        assertEquals(DexVersion.DEX012, Commands.parseVersion("012"));
        assertEquals(DexVersion.DEX013, Commands.parseVersion("013"));
    }

    @Test
    void milestonesRoundTripAndConvertToModern(@TempDir Path dir) throws Exception {
        for (DexVersion version : new DexVersion[]{
                DexVersion.DEX007, DexVersion.DEX009, DexVersion.DEX012, DexVersion.DEX013}) {
            Path in = dir.resolve(version.name() + ".dex");
            Files.write(in, build(version));

            Path same = dir.resolve(version.name() + ".same.dex");
            Commands.convert(in.toString(), version.name().replace("DEX", ""),
                    same.toString(), null, null, false);
            Map<?, ?> sameInfo = info(same.toString());
            assertEquals(version.name(), sameInfo.get("version"));
            assertEquals(1, classes(sameInfo));

            Path modern = dir.resolve(version.name() + ".035.dex");
            Commands.convert(in.toString(), "035", modern.toString(), null, null, false);
            Map<?, ?> modernInfo = info(modern.toString());
            assertEquals("DEX035", modernInfo.get("version"));
            assertEquals(1, classes(modernInfo));
        }
    }

    @Test
    void milestoneTargetRefusesCrossVersionAndModernInput(@TempDir Path dir) throws Exception {
        Path legacy = dir.resolve("m.dex");
        Files.write(legacy, build(DexVersion.DEX007));
        assertThrows(Commands.UsageException.class, () ->
                Commands.convert(legacy.toString(), "009", dir.resolve("x.dex").toString(),
                        null, null, false));

        Path modern = dir.resolve("modern.dex");
        Files.write(modern, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(26).withTargetForArt(true),
                Dex.of(ClassBuilder.build(TypeId.of("Ltest/M;"), cb -> cb
                        .withFlags(AccessFlag.PUBLIC)
                        .withSuperclass(TypeId.OBJECT)))));
        assertThrows(Commands.UsageException.class, () ->
                Commands.convert(modern.toString(), "007", dir.resolve("y.dex").toString(),
                        null, null, false));
    }

    @Test
    void ambiguitySweepCoversMilestones() {
        assertTrue(Commands.ambiguousBytes(DexVersion.DEX007).isEmpty());
        assertTrue(Commands.ambiguousBytes(DexVersion.DEX012).isEmpty());
        assertEquals(8, Commands.ambiguousBytes(DexVersion.DEX036).size());
        assertEquals(28, Commands.ambiguousBytes(DexVersion.DEX035).size());
    }

    @Test
    void candidatesAreVersionAware() {
        assertEquals(EnumSet.of(Opcode.CONST_HIGH16),
                Opcode.candidates(0x15, DexVersion.DEX035));
        assertEquals(EnumSet.of(Opcode.THROW_VERIFICATION_ERROR, Opcode.IPUT_CHAR_QUICK),
                Opcode.candidates(0xed, DexVersion.DEX035));
    }
}
