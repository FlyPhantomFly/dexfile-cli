package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.Parameter;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

/**
 * The recover subcommand: takes the method bodies a dump lacks from a second
 * dump that has them. Methods are paired by class, name and descriptor, never
 * by index, so the two files need not share their id tables.
 */
final class RecoverCommand {

    private static final int ACC_STATIC = 0x8;

    private RecoverCommand() {
    }

    /** A flat dex read with placeholders where code is lacking, and which methods those are. */
    private record Source(ReadResult rr, Map<MethodId, RawCode.State> states, CoverageCommand.Counts counts) {
        boolean lacksCode(MethodId id) {
            RawCode.State state = states.get(id);
            return state != null && state.lacksCode();
        }
    }

    private static Source read(String path, boolean strict, Integer apiOverride, String era) {
        byte[] data = readSingleDexFile(path, "recover");
        DexVersion version = versionAt(data, 0);
        if (version == null) {
            throw new DexIO.NotADexFile("'" + path + "' has no dex magic at byte 0");
        }
        if (!RawCode.supports(version) || version.isDexContainer()) {
            throw new UsageException("recover works on flat dexes (DEX035 to DEX040), and '" + path + "' is "
                    + version.name() + " — convert it first");
        }
        // read the header the library's way first: its error for a bad one is the useful one
        readAny(data, apiOverride, era, false);
        List<RawCode.Klass> classes = RawCode.walk(data, 0);
        byte[] readable = RawCode.withPlaceholders(data, classes);
        ReadResult rr;
        try {
            rr = readAny(readable, apiOverride, era, true);
        } catch (DexIO.InvalidDexFile e) {
            if (strict) {
                throw new DexIO.InvalidDexFile("'" + path + "': " + e.getMessage(), e);
            }
            rr = readAny(readable, apiOverride, era, false); // its good classes still have bodies to give
        }
        Map<MethodId, RawCode.State> states = new HashMap<>();
        for (RawCode.Klass cls : classes) {
            for (RawCode.Method m : cls.methods()) {
                try {
                    states.putIfAbsent(rr.cache().getMethod(m.index()), m.state());
                } catch (RuntimeException e) {
                    if (strict) {
                        throw new DexIO.InvalidDexFile("'" + path + "': method #" + m.index() + " does not read: "
                                + e.getMessage(), e);
                    }
                }
            }
        }
        return new Source(rr, states, CoverageCommand.count(classes));
    }

    static Map<String, Object> recover(String basePath, String restoredPath, String outPath, int limit,
                                       Integer apiOverride, String era, boolean allowAmbiguous) {
        Source base = read(basePath, true, apiOverride, era);
        Source restored = read(restoredPath, false, apiOverride, era);

        Map<MethodId, MethodDef> donors = new HashMap<>();
        int unreadable = CodeWalk.classes(restored.rr().cache(), cls -> {
            for (MethodDef m : cls.getMethods()) {
                donors.putIfAbsent(MethodId.of(cls.getType(), m.getName(), m.getProto()), m);
            }
        });

        List<Object> recovered = new ArrayList<>();
        List<Object> missing = new ArrayList<>();
        int[] n = new int[3]; // recovered, still without code, of those written with no code at all
        List<ClassDef> grafts = new ArrayList<>();
        List<ClassDef> classes = new ArrayList<>();
        for (ClassDef cls : base.rr().dex().getClasses()) {
            List<MethodDef> methods = new ArrayList<>();
            List<MethodDef> grafted = new ArrayList<>();
            boolean changed = false;
            for (MethodDef m : cls.getMethods()) {
                MethodId id = MethodId.of(cls.getType(), m.getName(), m.getProto());
                if (!base.lacksCode(id)) {
                    methods.add(m);
                    continue;
                }
                MethodDef donor = donors.get(id);
                String why = whyNot(m, donor, restored, id);
                Map<String, Object> row = Json.obj("class", cls.getType().getName(), "method", m.getName(),
                        "descriptor", m.getProto().getDescriptor(),
                        "state", base.states().get(id).name().toLowerCase(Locale.ROOT));
                if (why == null) {
                    MethodDef whole = MethodDef.raw(m.getName(), m.getReturnType(), parameters(m, donor),
                            m.getAccessFlags(), m.getHiddenApiFlags(), donor.getImplementation(), m.getAnnotations());
                    methods.add(whole);
                    grafted.add(whole);
                    changed = true;
                    if (n[0]++ < limit) {
                        recovered.add(row);
                    }
                    continue;
                }
                row.put("reason", why);
                if (n[1]++ < limit) {
                    missing.add(row);
                }
                if (base.states().get(id) == RawCode.State.ZEROED) {
                    methods.add(m); // its zeros are in the input: keep them
                } else {
                    // what was read here is a placeholder: write no code, as the
                    // input had none, instead of a body nobody recovered
                    n[2]++;
                    changed = true;
                    methods.add(MethodDef.unchecked(m.getName(), m.getReturnType(), m.getParameters(),
                            m.getAccessFlags(), m.getHiddenApiFlags(), null, m.getAnnotations()));
                }
            }
            classes.add(changed ? withMethods(cls, methods) : cls);
            if (!grafted.isEmpty()) {
                grafts.add(withMethods(cls, grafted));
            }
        }

        DexVersion version = base.rr().version();
        Map<String, Object> out = Json.obj("base", basePath, "restored", restoredPath, "version", version.name(),
                "without_code_before", base.counts().withoutCode(), "recovered", n[0], "still_without_code", n[1],
                "recovered_methods", recovered, "unrecovered_methods", missing,
                "truncated", n[0] > recovered.size() || n[1] > missing.size());
        if (unreadable > 0) {
            out.put("restored_unreadable_classes", unreadable);
        }
        if (n[0] == 0) {
            out.put("written", false);
            out.put("note", base.counts().withoutCode() == 0
                    ? "every method of the base that should have code has it; nothing was written"
                    : "the restored dex has no body for any method the base lacks; nothing was written");
            return out;
        }

        WriteOpts wo = writeOptionsEx(version, apiOverride, era);
        OdexScan own = scanModel(base.rr().dex(), version, base.rr().api(), era);
        OdexScan taken = scanModel(Dex.of(grafts), restored.rr().version(), restored.rr().api(), era);
        boolean overridden = guardAmbiguousWrite(own, wo, allowAmbiguous, "recover")
                | guardAmbiguousWrite(taken, wo, allowAmbiguous, "recover");
        OdexScan both = aggregateScans(List.of(own, taken), own.readApi(), own.readArt());
        byte[] bytes = encodeDex(wo.opts(), List.of(Dex.of(classes)), both.ambiguousOps(), both.ambiguousBytes(),
                "recover");
        String target = outPath != null ? outPath : defaultOut(basePath, ".recovered.dex");
        CoverageCommand.Counts[] after = new CoverageCommand.Counts[1];
        replaceFile(target, bytes, "recover", written -> {
            List<RawCode.Klass> walked = RawCode.walk(written, 0);
            readBack(RawCode.withPlaceholders(written, walked), "recover", target);
            after[0] = CoverageCommand.count(walked);
            if (after[0].withoutCode() != n[1]) {
                throw new IllegalStateException("the output lacks code in " + after[0].withoutCode()
                        + " methods, expected " + n[1] + " — no output was written to '" + target + "'");
            }
        });
        out.put("written", true);
        out.put("output", target);
        out.put("coverage", after[0].toJson());
        if (n[2] > 0) {
            out.put("warning", n[2] + " methods still have no code: ART refuses to load a dex with such a method, and "
                    + "the other commands refuse to read it. Run recover again on this output with another dump");
        }
        attachScan(out, both, overridden);
        return out;
    }

    /** Why the restored dex cannot give *m* its body, or null when it can. */
    private static String whyNot(MethodDef m, MethodDef donor, Source restored, MethodId id) {
        if (donor == null) {
            return restored.states().containsKey(id) ? "its class does not read in the restored dex"
                    : "not in the restored dex";
        }
        if (restored.lacksCode(id)) {
            return restored.states().get(id).name().toLowerCase(Locale.ROOT) + " in the restored dex too";
        }
        if (donor.getImplementation() == null) {
            return "native or abstract in the restored dex";
        }
        if ((donor.getAccessFlags() & ACC_STATIC) != (m.getAccessFlags() & ACC_STATIC)) {
            return "static in only one of the two dexes"; // the parameter registers would be off by one
        }
        return null;
    }

    /** Parameter names live in the debug info of the code, so they come with the body. */
    private static List<Parameter> parameters(MethodDef m, MethodDef donor) {
        List<Parameter> out = new ArrayList<>();
        for (int i = 0; i < m.getParameters().size(); i++) {
            Parameter own = m.getParameters().get(i);
            out.add(Parameter.of(own.getType(), donor.getParameters().get(i).getName(), own.getAnnotations()));
        }
        return out;
    }

    private static ClassDef withMethods(ClassDef cls, List<MethodDef> methods) {
        return ClassDef.of(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(), cls.getInterfaces(),
                cls.getSourceFile(), cls.getFields(), methods, cls.getAnnotations());
    }
}
