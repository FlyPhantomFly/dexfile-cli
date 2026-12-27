package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.immutable.FieldDef;
import com.v7878.dex.immutable.FieldId;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.immutable.value.EncodedString;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.dottedName;

/** The xrefs subcommand: where code refers to a class, a member or a string. */
final class XrefsCommand {

    private XrefsCommand() {
    }

    record Query(Set<String> classes, String method, String field, String descriptor, String string) {
    }

    static Query query(String classes, String method, String field, String descriptor, String string) {
        if ((classes == null) == (string == null)) {
            throw new UsageException("xrefs needs --class (with --method or --field for one member) or --string");
        }
        if (string != null && (method != null || field != null)) {
            throw new UsageException("--string does not go with --method or --field");
        }
        if (method != null && field != null) {
            throw new UsageException("xrefs takes --method or --field, not both");
        }
        if (descriptor != null && method == null && field == null) {
            throw new UsageException("--descriptor needs --method or --field");
        }
        Set<String> names = new LinkedHashSet<>();
        if (classes != null) {
            for (String c : classes.split(",")) {
                names.add(dottedName(c.strip()));
            }
        }
        return new Query(names, method, field, descriptor, string);
    }

    /** The ids of this dex the query is about; an empty set means the dex cannot match. */
    private static Set<Object> wanted(DexIO.DexReaderCache cache, Query q) {
        Set<Object> out = new HashSet<>();
        if (q.string() != null) {
            if (cache.getStrings().contains(q.string())) {
                out.add(q.string());
            }
            return out;
        }
        if (q.field() == null) {
            for (MethodId id : cache.getMethods()) {
                if (q.classes().contains(id.getDeclaringClass().getName())
                        && (q.method() == null || q.method().equals(id.getName()))
                        && (q.descriptor() == null || q.descriptor().equals(id.getProto().getDescriptor()))) {
                    out.add(id);
                }
            }
        }
        if (q.method() == null) {
            for (FieldId id : cache.getFields()) {
                if (q.classes().contains(id.getDeclaringClass().getName())
                        && (q.field() == null || q.field().equals(id.getName()))
                        && (q.descriptor() == null || q.descriptor().equals(id.getType().getDescriptor()))) {
                    out.add(id);
                }
            }
        }
        if (q.method() == null && q.field() == null) {
            for (TypeId id : cache.getTypes()) {
                if (q.classes().contains(id.baseType().getName())) {
                    out.add(id);
                }
            }
        }
        return out;
    }

    static String show(Object ref) {
        if (ref instanceof MethodId id) {
            return References.key(id);
        }
        if (ref instanceof FieldId id) {
            return References.key(id);
        }
        return ref instanceof TypeId t ? t.getDescriptor() : String.valueOf(ref);
    }

    static Map<String, Object> xrefs(String input, Query q, int limit, Integer apiOverride, String era) {
        List<Object> rows = new ArrayList<>();
        List<Object> skipped = new ArrayList<>();
        int[] n = new int[3]; // total, dexes, unreadable classes
        visit(input, apiOverride, era, false, skipped, unit -> {
            n[1]++;
            Set<Object> wanted = wanted(unit.rr().cache(), q);
            if (wanted.isEmpty()) {
                return true;
            }
            n[2] += CodeWalk.classes(unit.rr().cache(), cls -> {
                CodeWalk.code(cls, (c, m, offset, ins, ref) -> {
                    if (wanted.contains(ref) && n[0]++ < limit) {
                        rows.add(unit.label(Json.obj("class", c.getType().getName(),
                                "method", CodeWalk.signature(m), "offset", offset,
                                // a null instruction is a catch handler: the type
                                // is named in the try/catch table, not by an op
                                "op", ins == null ? ".catch" : ins.getName(),
                                "target", show(ref))));
                    }
                });
                if (q.string() != null) {
                    for (FieldDef f : cls.getFields()) {
                        if (f.getInitialValue() instanceof EncodedString s && s.getValue().equals(q.string())
                                && n[0]++ < limit) {
                            rows.add(unit.label(Json.obj("class", cls.getType().getName(),
                                    "field", f.getName(), "op", "static-value", "target", q.string())));
                        }
                    }
                }
            });
            return true;
        });
        Map<String, Object> out = Json.obj("input", input, "total", n[0], "shown", rows.size(),
                "truncated", n[0] > rows.size(), "refs", rows, "dexes_scanned", n[1]);
        report(out, n[2], skipped);
        if (n[0] == 0) {
            out.put("note", "matched by the class the instruction names: a call through a subclass names the "
                    + "subclass, and reflection is not seen (--reflections lists classes loaded by name)");
        }
        return out;
    }

    /** What a scan could not look at. */
    static void report(Map<String, Object> out, int unreadableClasses, List<Object> skipped) {
        if (unreadableClasses > 0) {
            out.put("unreadable_classes", unreadableClasses);
        }
        if (!skipped.isEmpty()) {
            out.put("skipped", skipped);
        }
    }
}
