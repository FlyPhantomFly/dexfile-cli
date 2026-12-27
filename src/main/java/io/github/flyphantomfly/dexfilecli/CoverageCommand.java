package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.immutable.MethodId;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.zip.ZipEntry;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;

/** The coverage subcommand: how many methods that should have code do, and which do not. */
final class CoverageCommand {

    private CoverageCommand() {
    }

    /** Counts of method states, for one dex or for the whole input. */
    static final class Counts {
        final int[] byState = new int[RawCode.State.values().length];
        int unreadableClasses;

        void add(RawCode.State state) {
            byState[state.ordinal()]++;
        }

        void add(Counts other) {
            for (int i = 0; i < byState.length; i++) {
                byState[i] += other.byState[i];
            }
            unreadableClasses += other.unreadableClasses;
        }

        int of(RawCode.State state) {
            return byState[state.ordinal()];
        }

        int withoutCode() {
            return of(RawCode.State.MISSING) + of(RawCode.State.ZEROED) + of(RawCode.State.MALFORMED);
        }

        Map<String, Object> toJson() {
            int concrete = of(RawCode.State.PRESENT) + withoutCode();
            Map<String, Object> out = Json.obj(
                    "methods", concrete + of(RawCode.State.NATIVE) + of(RawCode.State.ABSTRACT));
            for (RawCode.State state : RawCode.State.values()) {
                out.put(state.name().toLowerCase(Locale.ROOT), of(state));
            }
            out.put("concrete", concrete);
            // null, not 1.0: with nothing to have code there is no rate
            out.put("recovery_rate", concrete == 0 ? null : (double) of(RawCode.State.PRESENT) / concrete);
            if (unreadableClasses > 0) {
                out.put("unreadable_classes", unreadableClasses);
            }
            return out;
        }
    }

    static Counts count(List<RawCode.Klass> classes) {
        Counts out = new Counts();
        for (RawCode.Klass cls : classes) {
            if (cls.error() != null) {
                out.unreadableClasses++;
            }
            cls.methods().forEach(m -> out.add(m.state()));
        }
        return out;
    }

    static Map<String, Object> coverage(String input, int limit, Integer apiOverride, String era) {
        List<Object> rows = new ArrayList<>();
        List<Object> dexes = new ArrayList<>();
        List<Object> skipped = new ArrayList<>();
        Counts total = new Counts();
        if (isApk(input)) {
            try (ZipCompat.Opened opened = ZipCompat.open(Path.of(input))) {
                for (ZipEntry e : apkDexEntries(opened.zip(), input)) {
                    try (InputStream in = opened.zip().getInputStream(e)) {
                        byte[] data = ExtractCommand.readBounded(in,
                                ExtractCommand.DEFAULT_MAX_ENTRY_MB * 1024L * 1024L, e.getName());
                        scan(data, e.getName(), limit, apiOverride, era, rows, dexes, total);
                    } catch (IOException | DexIO.NotADexFile | DexIO.InvalidDexFile ex) {
                        skipped.add(Json.obj("name", e.getName(), "error", String.valueOf(ex.getMessage())));
                    }
                }
            } catch (IOException e) {
                throw new UsageException("cannot read zip '" + input + "': " + ioReason(e));
            }
            if (dexes.isEmpty()) {
                throw new DexIO.InvalidDexFile("no dex inside '" + input + "' reads: " + Json.encode(skipped));
            }
        } else {
            scan(readFile(input), null, limit, apiOverride, era, rows, dexes, total);
        }
        Map<String, Object> out = Json.obj("input", input, "dexes_scanned", dexes.size());
        out.putAll(total.toJson());
        out.put("without_code", rows);
        out.put("without_code_total", total.withoutCode());
        out.put("truncated", total.withoutCode() > rows.size());
        if (dexes.size() > 1) {
            out.put("dexes", dexes);
        }
        if (!skipped.isEmpty()) {
            out.put("skipped", skipped);
        }
        return out;
    }

    private static void scan(byte[] data, String entry, int limit, Integer apiOverride, String era,
                             List<Object> rows, List<Object> dexes, Counts total) {
        DexVersion version = versionAt(data, 0);
        if (version == null) {
            throw new DexIO.NotADexFile("no dex magic at byte 0 — run extract for a dex inside a wrapper");
        }
        if (!RawCode.supports(version)) {
            String message = "coverage reads DEX035 to DEX041, not " + version.name() + " — convert it first";
            if (entry != null) {
                throw new DexIO.InvalidDexFile(message); // one entry of an APK: reported in skipped
            }
            throw new UsageException(message);
        }
        for (ReadResult rr : readParts(data, apiOverride, era, false)) {
            String part = version.isDexContainer() ? rr.detected() : null;
            String name = entry == null ? part : part == null ? entry : entry + "#" + part;
            List<RawCode.Klass> classes = RawCode.walk(data, rr.headerOffset());
            Counts counts = count(classes);
            total.add(counts);
            Map<String, Object> dex = Json.obj("dex", name);
            dex.putAll(counts.toJson());
            dexes.add(dex);
            for (RawCode.Klass cls : classes) {
                for (RawCode.Method m : cls.methods()) {
                    if (m.state().lacksCode() && rows.size() < limit) {
                        Map<String, Object> row = row(rr, m);
                        if (name != null) {
                            row.put("dex", name);
                        }
                        rows.add(row);
                    }
                }
            }
        }
    }

    private static Map<String, Object> row(ReadResult rr, RawCode.Method m) {
        String state = m.state().name().toLowerCase(Locale.ROOT);
        try {
            MethodId id = rr.cache().getMethod(m.index());
            return Json.obj("class", id.getDeclaringClass().getName(), "method", id.getName(),
                    "descriptor", id.getProto().getDescriptor(), "method_index", m.index(), "state", state);
        } catch (RuntimeException e) {
            // a damaged id table must not hide that the method has no code
            return Json.obj("method_index", m.index(), "state", state, "error", String.valueOf(e.getMessage()));
        }
    }
}
