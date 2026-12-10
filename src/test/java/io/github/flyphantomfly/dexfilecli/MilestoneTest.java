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
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.immutable.bytecode.InstructionNv4c;
import com.v7878.dex.immutable.debug.StartLocal;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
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

    /** A milestone method that calls another (legacy m-invoke-static) and loads a string. */
    private static byte[] buildWithLegacyInvoke(DexVersion version) {
        return buildWithLegacyInvoke(version, false);
    }

    private static byte[] buildWithLegacyInvoke(DexVersion version, boolean typelessDebugLocal) {
        int flags = AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value();
        MethodId callee = MethodId.of(TypeId.of("Ltest/M;"), "m", ProtoId.of(TypeId.V));
        Object start = CodeBuilder.new_label();
        Object end = CodeBuilder.new_label();
        ClassDef cls = ClassBuilder.build(TypeId.of("Ltest/M;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("m", ProtoId.of(TypeId.V), flags, 0, CodeBuilder::return_void)
                .withMethodBody("s", ProtoId.of(TypeId.of("Ljava/lang/String;")), flags, 1, c -> {
                    c.label(start)
                            .raw(InstructionNv4c.of(Opcode.M_INVOKE_STATIC, 0, 0, 0, 0, 0, callee))
                            .const_string(0, "hello");
                    if (typelessDebugLocal) {
                        // dex debug info permits a local with no type, name or
                        // signature; the start entry is what real files carry.
                        c.local(start, 0, null, null, null);
                    }
                    c.label(end);
                    if (typelessDebugLocal) {
                        // the 007/009 locals table keeps only paired,
                        // non-empty ranges; the real files close their starts
                        c.end_local(end, 0);
                    }
                    c.return_object(0);
                }));
        WriteOptions wo = WriteOptions.defaultOptions()
                .withDexVersion(version)
                .withTargetApi(version.getMaxApi())
                .withTargetForArt(false)
                .withOdexInstructions(true);
        return DexIO.write(wo, Dex.of(cls));
    }

    @Test
    void patchOnAMilestoneWritesDex035(@TempDir Path dir) throws Exception {
        // the milestone writers refuse modern invoke-static, so writing the
        // LegacyRewriter output back as the milestone failed with invalid_dex
        Path ops = dir.resolve("ops.json");
        Files.writeString(ops, "{\"ops\":[{\"op\":\"replace-const-string\",\"old\":\"hello\",\"new\":\"world\"}]}");
        for (DexVersion version : new DexVersion[]{
                DexVersion.DEX007, DexVersion.DEX009, DexVersion.DEX012, DexVersion.DEX013}) {
            Path in = dir.resolve(version.name() + ".dex");
            Files.write(in, buildWithLegacyInvoke(version));
            Path out = dir.resolve(version.name() + ".patched.dex");
            Map<?, ?> r = Commands.patch(in.toString(), ops.toString(), out.toString(), null, null, false);
            assertEquals(version.name(), r.get("version_from"));
            assertEquals("DEX035", r.get("version_to"));
            Map<?, ?> outInfo = info(out.toString());
            assertEquals("DEX035", outInfo.get("version"));
            assertEquals(1, classes(outInfo));
            String text = new String(Files.readAllBytes(out), java.nio.charset.StandardCharsets.ISO_8859_1);
            assertTrue(text.contains("world") && !text.contains("hello"), version + ": string not replaced");
        }
    }

    @Test
    void patchToleratesDebugLocalsWithoutTypeNameOrSignature(@TempDir Path dir) throws Exception {
        // The HTC Sooner dex009/dex013 files carry StartLocal entries with a
        // null type (and no name/signature); rewriting that null through
        // OpRewriter.rewriteTypeId failed before the guard.
        Path ops = dir.resolve("ops.json");
        Files.writeString(ops, "{\"ops\":[{\"op\":\"replace-const-string\",\"old\":\"hello\",\"new\":\"world\"}]}");
        for (DexVersion version : new DexVersion[]{
                DexVersion.DEX007, DexVersion.DEX009, DexVersion.DEX012, DexVersion.DEX013}) {
            Path in = dir.resolve(version.name() + ".debug.dex");
            Files.write(in, buildWithLegacyInvoke(version, true));
            Path out = dir.resolve(version.name() + ".debug.patched.dex");
            Map<?, ?> r = Commands.patch(in.toString(), ops.toString(), out.toString(), null, null, false);
            assertEquals(version.name(), r.get("version_from"));
            assertEquals("DEX035", r.get("version_to"));

            Dex dex = DexIO.read(Files.readAllBytes(out));
            MethodDef method = dex.getClasses().get(0).getMethods().stream()
                    .filter(m -> m.getName().equals("s"))
                    .findFirst().orElseThrow();
            StartLocal local = method.getImplementation().getDebugItems().stream()
                    .filter(i -> i instanceof StartLocal)
                    .map(i -> (StartLocal) i)
                    .findFirst().orElseThrow();
            assertNull(local.getType(), version + ": debug type");
            assertNull(local.getName(), version + ": debug name");
            assertNull(local.getSignature(), version + ": debug signature");
        }
    }
}
