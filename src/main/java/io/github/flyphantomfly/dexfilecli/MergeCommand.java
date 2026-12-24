package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexVersion;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.TypeId;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

/** The merge subcommand. */
final class MergeCommand {

    private MergeCommand() {
    }

    static Map<String, Object> merge(List<String> inputs, String outPath,
                                     Integer apiOverride, String era, boolean allowAmbiguous,
                                     boolean allowCdex) {
        if (inputs.size() < 2) {
            throw new UsageException("merge needs at least two dex files");
        }
        DexVersion target;
        if (allowCdex) {
            target = DexVersion.CDEX001;
            if (apiOverride != null && (apiOverride < target.getMinApi()
                    || apiOverride > target.getMaxApi())) {
                throw new UsageException("cdex output requires --api "
                        + target.getMinApi() + ".." + target.getMaxApi()
                        + " (got " + apiOverride + ")");
            }
        } else {
            target = DexVersion.forApi(apiOverride != null ? apiOverride : 21);
        }
        WriteOpts wo = writeOptionsEx(target, apiOverride, era);

        List<ClassDef> classes = new ArrayList<>();
        Map<TypeId, String> owner = new LinkedHashMap<>();
        List<Object> perInput = new ArrayList<>();
        Set<String> versions = new java.util.TreeSet<>();
        List<OdexScan> scans = new ArrayList<>();
        for (String input : inputs) {
            byte[] data = readSingleDexFile(input, "merge");
            ReadResult rr = readAny(data, apiOverride, era, true);
            requireSingleDex(rr, "merge");
            versions.add(rr.version().name());
            int added = 0;
            for (ClassDef cls : toModernIfNeeded(rr.version(), rr.dex()).getClasses()) {
                String prev = owner.putIfAbsent(cls.getType(), input);
                if (prev != null) {
                    throw new UsageException("duplicate class '" + cls.getType().getName()
                            + "' in '" + input + "' and '" + prev + "' — remove it from one of them first");
                }
                classes.add(cls);
                added++;
            }
            scans.add(scanModel(rr.dex(), rr.version(), rr.api(), era));
            perInput.add(Json.obj("file", input, "version", rr.version().name(),
                    "classes", added));
            // per-input scan keys ride inside each per_input entry
            Map<String, Object> last = (Map<String, Object>) perInput.get(perInput.size() - 1);
            attachScan(last, scans.get(scans.size() - 1), false);
        }
        // C4: the guard must judge each input's ambiguous bytes against the
        // interpretation THEY were read under — the old aggregate used
        // scans.get(0).readApi()/readArt(), so a merge was refused or allowed
        // depending on INPUT ORDER (reproduced: merge --allow-cdex plain.dex
        // odexd.dex rc=5, but odexd.dex plain.dex rc=0; the ambiguous input
        // was read at exactly the write interpretation in the second case).
        boolean overridden = false;
        for (OdexScan scan : scans) {
            if (guardAmbiguousWrite(scan, wo, allowAmbiguous, "merge")) {
                overridden = true;
            }
        }
        OdexScan agg = aggregateScans(scans, scans.isEmpty() ? 0 : scans.get(0).readApi(),
                scans.isEmpty() ? false : scans.get(0).readArt());

        String path = outPath != null ? outPath : defaultOut(inputs.get(0), ".merged.dex");
        // N4: writeDex itself maps a 64K-limit write failure to the usage
        // error below (with the "merge each shard" tail via the command tag)
        writeDex(path, wo.opts(), Dex.of(classes), target,
                agg.ambiguousOps(), agg.ambiguousBytes(), "merge");
        boolean cdexOut = target.isCompact();
        boolean containerOut = target.isDexContainer();
        Map<String, Object> out = Json.obj(
                "inputs", inputs,
                "out", path,
                "target_version", target.name(),
                "classes", classes.size(),
                "per_input", perInput,
                "source_versions", versions,
                "cdex_written", cdexOut,
                "container_written", containerOut,
                "odex_instructions", agg.odexInstructions(),
                "note", cdexOut
                        ? "cdex output is a standalone/analysis artifact — not PathClassLoader-loadable on-device"
                        : containerOut
                        ? "merged into a single-component DEX041 container; each component still observes the 64K section limits"
                        : "merged into a single dex; if a section exceeds 64K the write fails with the limit named — split first");
        if (agg.ambiguousOdexInstructions() > 0) {
            out.put("ambiguous_odex_instructions", agg.ambiguousOdexInstructions());
            out.put("ambiguous_bytes", agg.ambiguousBytes().stream()
                    .map(b -> String.format("0x%02x", b)).toList());
            if (overridden) {
                // C4: the note must name the interpretation the ambiguous
                // inputs were read under — not input 0's
                List<String> interps = scans.stream()
                        .filter(s -> s.ambiguousOdexInstructions() > 0)
                        .map(s -> "api " + s.readApi() + ", " + (s.readArt() ? "art" : "dalvik"))
                        .distinct()
                        .toList();
                out.put("warning", ambiguousNote(String.join(" and ", interps),
                        String.join(", ", agg.ambiguousOps()), hexBytes(agg.ambiguousBytes())));
            }
        }
        return out;
    }
}
