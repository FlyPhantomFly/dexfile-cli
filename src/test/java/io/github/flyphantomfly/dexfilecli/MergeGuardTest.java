package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.WriteOptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * C4: the merge guard must judge each input's ambiguous bytes against the
 * interpretation THAT input was read under. The old code built the aggregate
 * from scans.get(0).readApi()/readArt(), so the verdict depended on input
 * order: with the ambiguous input LAST, the guard evaluated input 0's
 * interpretation (reproduced: merge --allow-cdex plain.dex odexd.dex was
 * refused rc=5 while odexd.dex plain.dex was written rc=0 — the ambiguous
 * input was read at exactly the write interpretation).
 */
class MergeGuardTest {

    private static Path assemble(Path dir, String name, String smali) throws Exception {
        Path smaliPath = dir.resolve(name + ".smali");
        Files.writeString(smaliPath, smali, StandardCharsets.UTF_8);
        Path dex = dir.resolve(name + ".dex");
        Commands.assemble(smaliPath.toString(), dex.toString(), null, null);
        return dex;
    }

    @Test
    void mergeGuardJudgesEachInputAgainstItsOwnRead(@TempDir Path dir) throws Exception {
        // odex fixture: invoke-direct-empty (odex byte 0xf0) — era-ambiguous
        Path odexDex = assemble(dir, "odexd", """
                .class public Lcom/c4/D;
                .super Ljava/lang/Object;

                .method public constructor <init>()V
                    .registers 1
                    invoke-direct-empty {p0}, Ljava/lang/Object;-><init>()V
                    return-void
                .end method
                """);
        // plain fixture: no odex instructions at all
        Path plainDex = assemble(dir, "plain", """
                .class public Lcom/c4/P;
                .super Ljava/lang/Object;

                .method public static hi()Ljava/lang/String;
                    .registers 1
                    const-string v0, "plain"
                    return-object v0
                .end method
                """);

        // pair sanity: the odex fixture really carries an era-ambiguous op
        Map<String, Object> scan = Commands.info(odexDex.toString(), null, false, 100, null, true);
        assertEquals(1, ((Number) scan.get("ambiguous_odex_instructions")).intValue(),
                "fixture must carry exactly one ambiguous odex instruction");
        Map<String, Object> plainScan = Commands.info(plainDex.toString(), null, false, 100, null, true);
        assertFalse(plainScan.containsKey("odex_instructions"), "plain fixture has no odex ops");

        // order A: ambiguous input first — allowed before AND after the fix
        // (its read interpretation (api 28, art) equals the cdex write's)
        assertDoesNotThrow(() -> Commands.merge(
                List.of(odexDex.toString(), plainDex.toString()),
                dir.resolve("mA.dex").toString(), null, null, false, true));

        // order B: ambiguous input LAST — REFUSED before the fix (the guard
        // used input 0's interpretation, plain's (api 34, art)); the same
        // bytes were read at exactly the write interpretation, so per-input
        // evaluation writes it — both orderings must now agree
        assertDoesNotThrow(() -> Commands.merge(
                List.of(plainDex.toString(), odexDex.toString()),
                dir.resolve("mB.dex").toString(), null, null, false, true));

        // a genuine mismatch is still refused (no --allow-ambiguous-odex, the
        // plain write target differs from the odex input's read interpretation)
        assertThrows(Commands.AmbiguousOdexException.class, () -> Commands.merge(
                List.of(plainDex.toString(), odexDex.toString()),
                dir.resolve("mC.dex").toString(), null, null, false, false));
    }

    /**
     * Found while probing the C4 merge pair: --era dalvik clamps the write
     * api to 20, which cdex (minApi 28) and DEX041 containers (minApi 35)
     * reject with a raw IllegalArgumentException ("Target api(20) is less
     * than required(28) for CDEX001", kind=unexpected exit 1). The
     * combination must be a usage error before any dex is touched.
     */
    @Test
    void eraDalvikCannotWriteHighMinimumVersions(@TempDir Path dir) throws Exception {
        Commands.UsageException cdex = assertThrows(Commands.UsageException.class,
                () -> Commands.merge(
                        List.of(dir.resolve("a.dex").toString(), dir.resolve("b.dex").toString()),
                        dir.resolve("m.dex").toString(), null, "dalvik", false, true));
        assertTrue(String.valueOf(cdex.getMessage()).contains("CDEX001"));

        // convert computes its write options AFTER reading the input — the
        // input must be a real dex for the era guard to fire
        Path input = dir.resolve("in.dex");
        Files.write(input, DexIO.write(WriteOptions.defaultOptions()
                        .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                PatchOpsTest.trivialDex()));
        Commands.UsageException container = assertThrows(Commands.UsageException.class,
                () -> Commands.convert(input.toString(), "041",
                        dir.resolve("out.dex").toString(), null, "dalvik", false));
        assertTrue(String.valueOf(container.getMessage()).contains("DEX041"));
    }
}
