package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.TypeId;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.dottedName;

/** The methods subcommand: methods by class, name and access flag, with callers and callees on request. */
final class MethodsCommand {

    /** How many callers and callees one method lists. */
    private static final int MAX_CALLS = 20;

    private MethodsCommand() {
    }

    private static final class Row {
        final Map<String, Object> json;
        final Set<String> callers = new LinkedHashSet<>();
        final Set<String> callees = new LinkedHashSet<>();

        Row(Map<String, Object> json) {
            this.json = json;
        }
    }

    static Map<String, Object> methods(String input, String classFilter, String methodFilter, String flag,
                                       boolean calls, int limit, Integer apiOverride, String era) {
        String inClass = classFilter == null ? "" : dottedName(classFilter);
        String inName = methodFilter == null ? "" : methodFilter.toLowerCase(Locale.ROOT);
        int mask = flag == null ? 0 : OpRewriter.flagValue(flag);
        List<Object> skipped = new ArrayList<>();
        List<DexUnit> units = load(input, apiOverride, era, false, skipped);
        Map<String, Row> rows = new LinkedHashMap<>();
        Set<String> defined = new java.util.HashSet<>();
        Set<String> counted = new java.util.HashSet<>();
        int[] n = new int[4]; // matching, classes, methods, unreadable classes
        for (DexUnit unit : units) {
            Map<TypeId, Integer> typeIndex = index(unit.rr().cache().getTypes());
            Map<MethodId, Integer> methodIndex = index(unit.rr().cache().getMethods());
            n[3] += CodeWalk.classes(unit.rr().cache(), cls -> {
                n[1]++;
                String owner = cls.getType().getName();
                for (MethodDef m : cls.getMethods()) {
                    n[2]++;
                    MethodId id = MethodId.of(cls.getType(), m.getName(), m.getProto());
                    if (calls) {
                        defined.add(References.key(id));
                    }
                    // a class defined in two dexes is one method (the runtime loads the
                    // first); counting it twice made total > shown and truncated true
                    if (!matches(owner, m.getName(), inClass, inName)
                            || mask != 0 && (m.getAccessFlags() & mask) != mask
                            || !counted.add(References.key(id)) || n[0]++ >= limit) {
                        continue;
                    }
                    rows.putIfAbsent(References.key(id), new Row(unit.label(Json.obj("class", owner,
                            "method", m.getName(), "descriptor", m.getProto().getDescriptor(),
                            "flags", AccessFlag.formatAccessFlagsForMethod(m.getAccessFlags()),
                            "class_index", typeIndex.get(cls.getType()), "method_index", methodIndex.get(id)))));
                }
            });
        }
        if (calls) {
            if (mask == 0) {
                addExternal(units, defined, inClass, inName, limit, rows, n);
            }
            for (DexUnit unit : units) {
                CodeWalk.classes(unit.rr().cache(), cls -> CodeWalk.code(cls, (c, m, offset, ins, ref) -> {
                    if (!(ref instanceof MethodId id)) {
                        return;
                    }
                    String caller = c.getType().getDescriptor() + "->" + CodeWalk.signature(m);
                    String callee = References.key(id);
                    Row called = rows.get(callee);
                    if (called != null) {
                        called.callers.add(caller);
                    }
                    Row calling = rows.get(caller);
                    if (calling != null) {
                        calling.callees.add(callee);
                    }
                }));
            }
        }
        List<Object> list = new ArrayList<>();
        for (Row row : rows.values()) {
            if (calls) {
                put(row.json, "callers", row.callers);
                put(row.json, "callees", row.callees);
            }
            list.add(row.json);
        }
        Map<String, Object> out = Json.obj("input", input, "total", n[0], "shown", list.size(),
                "truncated", n[0] > list.size(), "methods", list, "dexes_scanned", units.size(),
                "classes_scanned", n[1], "methods_scanned", n[2]);
        XrefsCommand.report(out, n[3], skipped);
        return out;
    }

    /** Methods the code calls and the input does not define: only their callers are known. */
    private static void addExternal(List<DexUnit> units, Set<String> defined, String inClass, String inName,
                                    int limit, Map<String, Row> rows, int[] n) {
        Set<String> seen = new java.util.HashSet<>();
        for (DexUnit unit : units) {
            for (MethodId id : unit.rr().cache().getMethods()) {
                String key = References.key(id);
                if (matches(id.getDeclaringClass().getName(), id.getName(), inClass, inName)
                        && !defined.contains(key) && seen.add(key) && n[0]++ < limit) {
                    rows.put(key, new Row(Json.obj("class", id.getDeclaringClass().getName(),
                            "method", id.getName(), "descriptor", id.getProto().getDescriptor(),
                            "external", true)));
                }
            }
        }
    }

    private static boolean matches(String owner, String name, String inClass, String inName) {
        return owner.contains(inClass) && name.toLowerCase(Locale.ROOT).contains(inName);
    }

    private static void put(Map<String, Object> json, String key, Set<String> refs) {
        json.put(key, refs.stream().limit(MAX_CALLS).toList());
        if (refs.size() > MAX_CALLS) {
            json.put(key + "_total", refs.size());
        }
    }

    private static <T> Map<T, Integer> index(List<T> ids) {
        Map<T, Integer> out = new HashMap<>();
        for (int i = 0; i < ids.size(); i++) {
            out.putIfAbsent(ids.get(i), i);
        }
        return out;
    }
}
