package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

/** The info subcommand. */
final class InfoCommand {

    private InfoCommand() {
    }

    static Map<String, Object> info(String file, Integer apiOverride, boolean listClasses, int limit,
                                    String era, boolean scan) {
        byte[] data = readSingleDexFile(file, "info");
        DexVersion atZero = versionAt(data, 0);
        if (atZero != null && atZero.isDexContainer()) {
            requirePin(atZero, apiOverride, era);
            Dex[] parts = DexIO.readDexContainer(readOptions(atZero, apiOverride, era), data, 0);
            List<Object> infos = new ArrayList<>();
            int readApi = apiOverride != null ? apiOverride : atZero.getMinApi();
            List<OdexScan> scans = new ArrayList<>();
            for (int i = 0; i < parts.length; i++) {
                Map<String, Object> part = dexInfo(parts[i], atZero, "flat", "part" + i);
                if (scan) {
                    OdexScan s = scanModel(parts[i], atZero, readApi, era);
                    scans.add(s);
                    part.putAll(s.toJson());
                }
                infos.add(part);
            }
            Map<String, Object> out = Json.obj("file", file, "container", true, "version", atZero.name(),
                    "parts", infos, "part_count", parts.length);
            if (scan) {
                boolean art = readArtOf(readApi, era);
                out.putAll(aggregateScans(scans, readApi, art).toJson());
            }
            return out;
        }
        ReadResult rr = readAny(data, apiOverride, era, listClasses || scan);
        Map<String, Object> out = dexInfo(rr);
        out.put("file", file);
        if (scan) {
            attachScan(out, scanModel(rr.dex(), rr.version(), rr.api(), era), false);
        }
        if (listClasses) {
            List<String> names = new ArrayList<>();
            for (ClassDef cls : rr.cache().getClasses()) {
                names.add(cls.getType().getName());
            }
            names.sort(String.CASE_INSENSITIVE_ORDER);
            out.put("classes_list", names.subList(0, Math.min(limit, names.size())));
            out.put("classes_list_total", names.size());
            if (names.size() > limit) {
                out.put("classes_truncated", true);
            }
        }
        return out;
    }

    static Map<String, Object> dexInfo(ReadResult rr) {
        Map<String, Object> counts = Json.obj(
                "classes", rr.cache().getClasses().size(),
                "methods", rr.cache().getMethods().size(),
                "fields", rr.cache().getFields().size(),
                "strings", rr.cache().getStrings().size(),
                "types", rr.cache().getTypes().size(),
                "map_items", rr.cache().getMapItems().size(),
                "method_handles", rr.cache().getMethodHandles().size(),
                "call_sites", rr.cache().getCallSites().size());
        Map<String, Object> out = Json.obj(
                "version", rr.version().name(),
                "target_api", rr.api(),
                "compact", rr.version().isCompact(),
                "container", rr.version().isDexContainer(),
                "detected", rr.detected(),
                "counts", counts);
        return out;
    }

    static Map<String, Object> dexInfo(Dex dex, DexVersion version, String detected, String label) {
        Map<String, Object> out = Json.obj(
                "label", label,
                "version", version.name(),
                "target_api", version.getMinApi(),
                "compact", version.isCompact(),
                "container", version.isDexContainer(),
                "detected", detected,
                "counts", Json.obj("classes", dex.getClasses().size()));
        return out;
    }
}
