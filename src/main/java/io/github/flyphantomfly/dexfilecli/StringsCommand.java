package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.immutable.FieldDef;
import com.v7878.dex.immutable.value.EncodedString;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import static io.github.flyphantomfly.dexfilecli.DexInput.*;

/** The strings subcommand: the string tables, or with usage the strings code and static fields hold. */
final class StringsCommand {

    /** How many users one string lists. */
    private static final int MAX_USERS = 20;

    private StringsCommand() {
    }

    private static final class Hit {
        final Set<String> dexes = new LinkedHashSet<>();
        final List<Object> users = new ArrayList<>();
        int uses;

        void use(DexUnit unit, String user) {
            if (uses++ < MAX_USERS) {
                users.add(unit.dex() == null ? user : unit.dex() + ": " + user);
            }
        }
    }

    static Map<String, Object> strings(String input, String regex, boolean usage, int limit,
                                       Integer apiOverride, String era) {
        Pattern pattern;
        try {
            pattern = regex == null ? null : Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            throw new UsageException("--regex: " + e.getMessage());
        }
        Map<String, Hit> hits = new TreeMap<>();
        List<Object> skipped = new ArrayList<>();
        int[] unreadable = new int[1];
        visit(input, apiOverride, era, false, skipped, unit -> {
            Set<String> here = new java.util.HashSet<>();
            for (String s : unit.rr().cache().getStrings()) {
                if (pattern == null || pattern.matcher(s).find()) {
                    here.add(s);
                    if (!usage && unit.dex() != null) {
                        hits.computeIfAbsent(s, k -> new Hit()).dexes.add(unit.dex());
                    } else if (!usage) {
                        hits.computeIfAbsent(s, k -> new Hit());
                    }
                }
            }
            if (!usage || here.isEmpty()) {
                return true;
            }
            unreadable[0] += CodeWalk.classes(unit.rr().cache(), cls -> {
                CodeWalk.code(cls, (c, m, offset, ins, ref) -> {
                    if (ref instanceof String s && here.contains(s)) {
                        hits.computeIfAbsent(s, k -> new Hit()).use(unit,
                                c.getType().getName() + "->" + CodeWalk.signature(m));
                    }
                });
                for (FieldDef f : cls.getFields()) {
                    if (f.getInitialValue() instanceof EncodedString s && here.contains(s.getValue())) {
                        hits.computeIfAbsent(s.getValue(), k -> new Hit()).use(unit,
                                cls.getType().getName() + "->" + f.getName() + " (static value)");
                    }
                }
            });
            return true;
        });
        List<Object> rows = new ArrayList<>();
        for (var e : hits.entrySet()) {
            if (rows.size() >= limit) {
                break;
            }
            Hit h = e.getValue();
            Map<String, Object> row = Json.obj("string", e.getKey());
            if (!h.dexes.isEmpty()) {
                row.put("dexes", new ArrayList<>(h.dexes));
            }
            if (usage) {
                row.put("uses", h.uses);
                row.put("used_by", h.users);
            }
            rows.add(row);
        }
        Map<String, Object> out = Json.obj("input", input, "total", hits.size(), "shown", rows.size(),
                "truncated", hits.size() > rows.size(), "strings", rows);
        XrefsCommand.report(out, unreadable[0], skipped);
        return out;
    }
}
