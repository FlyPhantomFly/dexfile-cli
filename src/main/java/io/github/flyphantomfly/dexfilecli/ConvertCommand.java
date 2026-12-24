package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.rewriter.LegacyRewriter;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

/** The convert subcommand. */
final class ConvertCommand {

    private ConvertCommand() {
    }

    static Map<String, Object> convert(String input, String toVersion, String outPath, Integer apiOverride, String era,
                                       boolean allowAmbiguous) {
        byte[] data = readSingleDexFile(input, "convert");
        DexVersion target = parseVersion(toVersion);
        List<Object> converted = new ArrayList<>();
        DexVersion atZero = versionAt(data, 0);
        if (atZero != null && atZero.isDexContainer()) {
            if (target.isMilestone()) {
                throw new UsageException("milestone target " + target.name()
                        + " cannot be written from a dex container — extract or convert to a flat version first");
            }
            requirePin(atZero, apiOverride, era);
            WriteOpts wo = writeOptionsEx(target, apiOverride, era);
            Dex[] parts = DexIO.readDexContainer(readOptions(atZero, apiOverride, era), data, 0);
            int readApi = apiOverride != null ? apiOverride : atZero.getMinApi();
            List<OdexScan> scans = new ArrayList<>();
            for (Dex part : parts) {
                scans.add(scanModel(part, atZero, readApi, era));
            }
            boolean overridden = guardAmbiguousWrite(
                    aggregateScans(scans, readApi, readArtOf(readApi, era)), wo, allowAmbiguous, "convert");
            for (int i = 0; i < parts.length; i++) {
                String path = (outPath != null && parts.length == 1)
                        ? outPath
                        : (outPath != null ? stripDex(outPath) + ".part" + i + ".dex" : defaultOut(input, ".part" + i + "." + shortVer(target) + ".dex"));
                // A6 (convert-container): route the part write through writeDex
                // so a write-constraint failure is the honest invalid_dex
                // (exit 4) instead of a raw IllegalArgumentException — the
                // same mapping assemble/extract use. Options were already
                // honored here; the mapping was the missing half.
                writeDex(path, wo.opts(), parts[i], atZero,
                        scans.get(i).ambiguousOps(), scans.get(i).ambiguousBytes(), "convert");
                Map<String, Object> entry = Json.obj("path", path, "from", atZero.name(), "to", target.name(),
                        "classes", parts[i].getClasses().size());
                attachScan(entry, scans.get(i), overridden);
                converted.add(entry);
            }
        } else {
            ReadResult rr = readAny(data, apiOverride, era, true);
            Dex outDex;
            WriteOpts wo;
            if (target.isMilestone()) {
                if (rr.version() != target) {
                    throw new UsageException("milestone target " + target.name()
                            + " supports only a same-version round-trip (input is " + rr.version().name()
                            + "); convert to 035+ for a cross-version rewrite");
                }
                outDex = rr.dex(); // no LegacyRewriter: the target is the input's own format
                wo = writeOptionsEx(target, apiOverride != null ? apiOverride : rr.api(), era);
            } else {
                outDex = toModernIfNeeded(rr.version(), rr.dex());
                wo = writeOptionsEx(target, apiOverride, era);
            }
            String path = outPath != null ? outPath : defaultOut(input, "." + shortVer(target) + ".dex");
            OdexScan scan = scanModel(rr.dex(), rr.version(), rr.api(), era);
            boolean overridden = guardAmbiguousWrite(scan, wo, allowAmbiguous, "convert");
            writeDex(path, wo.opts(), outDex, rr.version(),
                    scan.ambiguousOps(), scan.ambiguousBytes(), "convert");
            Map<String, Object> entry = Json.obj("path", path, "from", rr.version().name(), "to", target.name(),
                    "classes", rr.cache().getClasses().size(), "detected", rr.detected());
            attachScan(entry, scan, overridden);
            converted.add(entry);
        }
        return Json.obj("input", input, "target_version", target.name(), "converted", converted);
    }
}
