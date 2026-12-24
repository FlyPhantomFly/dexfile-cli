package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.immutable.Dex;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

/** The split subcommand. */
final class SplitCommand {

    private SplitCommand() {
    }

    static Map<String, Object> split(String input, String outDir, Integer apiOverride, String era,
                                     boolean allowAmbiguous) {
        byte[] data = readSingleDexFile(input, "split");
        ReadResult rr = readAny(data, apiOverride, era, true);
        requireSingleDex(rr, "split");
        String dir = outDir != null ? outDir : defaultOut(input, "_split");
        WriteOpts wo = writeOptionsEx(parseVersion("035"), apiOverride, era);
        OdexScan scan = scanModel(rr.dex(), rr.version(), rr.api(), era);
        boolean overridden = guardAmbiguousWrite(scan, wo, allowAmbiguous, "split");
        List<Dex> parts = DexIO.balanceAll(wo.opts(),
                toModernIfNeeded(rr.version(), rr.dex()).getClasses());
        String stem = Path.of(input).getFileName().toString();
        if (stem.endsWith(".dex")) {
            stem = stem.substring(0, stem.length() - 4);
        }
        List<Object> written = new ArrayList<>();
        for (int i = 0; i < parts.size(); i++) {
            String path = Path.of(dir, stem + ".part" + i + ".dex").toString();
            writeDex(path, wo.opts(), parts.get(i), rr.version(),
                    scan.ambiguousOps(), scan.ambiguousBytes(), "split");
            written.add(Json.obj("path", path, "classes", parts.get(i).getClasses().size()));
        }
        Map<String, Object> out = Json.obj("input", input, "out_dir", dir, "total_classes", rr.cache().getClasses().size(),
                "parts", written, "part_count", parts.size(),
                "note", "DexBalancer decides the shard count (64K-reference limit)");
        attachScan(out, scan, overridden);
        return out;
    }
}
