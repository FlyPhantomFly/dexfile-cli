package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.FieldId;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.TypeId;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

/** The patch subcommand. */
final class PatchCommand {

    private PatchCommand() {
    }

    static Map<String, Object> patch(String input, String opsPath, String outPath, Integer apiOverride, String era,
                                     boolean allowAmbiguous, boolean dryRun) {
        byte[] data = readFile(input);
        String opsJson;
        try {
            opsJson = Files.readString(Path.of(opsPath), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UsageException("cannot read ops file '" + opsPath + "': " + e.getMessage());
        }
        Object parsedOps;
        try {
            parsedOps = Json.parse(opsJson);
        } catch (IllegalArgumentException e) {
            // the caller's file, not an internal error: exit 2, not 1
            throw new UsageException("ops file '" + opsPath + "' is not valid JSON: " + e.getMessage());
        }
        List<?> list;
        if (parsedOps instanceof List<?>) {
            list = (List<?>) parsedOps;
        } else if (parsedOps instanceof Map<?, ?> wrapper && wrapper.get("ops") instanceof List<?> inner) {
            list = inner; // accept {"ops": [...]} wrappers too
        } else {
            throw new UsageException("ops file must contain a JSON array of operations "
                    + "(bare array or {\"ops\": [...]})");
        }
        List<Map<String, Object>> ops = new ArrayList<>();
        for (Object o : list) {
            if (!(o instanceof Map)) {
                throw new UsageException("each operation must be a JSON object");
            }
            @SuppressWarnings("unchecked")
            Map<String, Object> op = (Map<String, Object>) o;
            requireOp(op);
            normalizeClassNames(op);
            ops.add(op);
        }
        if (ops.isEmpty()) {
            throw new UsageException("ops list is empty");
        }

        boolean apk = isApk(input);
        List<DexUnit> units = load(input, apiOverride, era, true, null);
        List<Dex> sources = new ArrayList<>();
        List<ClassDef> classes = new ArrayList<>();
        for (DexUnit unit : units) {
            sources.add(toModernIfNeeded(unit.rr().version(), unit.rr().dex()));
            classes.addAll(sources.get(sources.size() - 1).getClasses());
        }
        // a new name or to_class goes into every dex that refers to the member, so each must be able to hold it
        DexVersion oldest = units.stream().map(u -> writeVersion(u.rr().version()))
                .min(Comparator.comparingInt(DexVersion::getMinApi)).orElseThrow();
        ops.forEach(op -> checkNewName(op, oldest));
        OpRewriter rewriter = new OpRewriter(ops, classes, units.stream().map(u -> u.rr().cache()).toList());
        for (Map<String, Object> op : ops) {
            Object dex = op.get("dex");
            if (dex != null && units.stream().noneMatch(u -> dex.equals(u.dex()) || dex.equals(u.entry()))) {
                throw new UsageException(op.get("op") + ": the input has no dex '" + dex + "'");
            }
        }

        // the dexes of one physical file: an APK entry, or the whole input
        Map<String, List<Integer>> files = new LinkedHashMap<>();
        for (int i = 0; i < units.size(); i++) {
            files.computeIfAbsent(apk ? units.get(i).entry() : "", k -> new ArrayList<>()).add(i);
        }
        List<Dex> patched = new ArrayList<>();
        List<Boolean> changed = new ArrayList<>();
        for (int i = 0; i < units.size(); i++) {
            String ownFile = apk ? units.get(i).entry() : "";
            boolean firstOfEntry = files.get(ownFile).get(0) == i;
            patched.add(rewriter.rewriteUnit(units.get(i), sources.get(i), i == 0, firstOfEntry));
            changed.add(rewriter.changed);
        }
        // an APK is never written: its changed dexes go into a directory for dex_swap
        String target = outPath != null ? outPath : apk ? defaultOut(input, "_patched") : input;
        List<Encoded> encoded = new ArrayList<>();
        List<DexIO.DexReaderCache> after = new ArrayList<>();
        List<OdexScan> scans = new ArrayList<>();
        boolean overridden = false;
        for (var file : files.entrySet()) {
            List<Integer> parts = file.getValue();
            if (apk && parts.stream().noneMatch(changed::get)) {
                parts.forEach(i -> after.add(units.get(i).rr().cache()));
                continue;
            }
            ReadResult first = units.get(parts.get(0)).rr();
            DexVersion to = writeVersion(first.version());
            WriteOpts wo = writeOptionsEx(to, apiOverride, era);
            List<OdexScan> own = new ArrayList<>();
            for (int i : parts) {
                // the scanned model is what was read, before the ops touched it
                ReadResult rr = units.get(i).rr();
                own.add(scanModel(rr.dex(), rr.version(), rr.api(), era));
                overridden |= guardAmbiguousWrite(own.get(own.size() - 1), wo, allowAmbiguous, "patch");
            }
            scans.addAll(own);
            OdexScan scan = aggregateScans(own, own.get(0).readApi(), own.get(0).readArt());
            byte[] bytes = encodeDex(wo.opts(), parts.stream().map(patched::get).toList(),
                    scan.ambiguousOps(), scan.ambiguousBytes(), "patch");
            for (ReadResult rr : readBack(bytes, "patch", target)) {
                after.add(rr.cache());
            }
            encoded.add(new Encoded(file.getKey(), apk ? Path.of(target, file.getKey()).toString() : target,
                    first.version(), to, bytes));
        }
        Set<String> brokenBefore = References.notFound(units.stream().map(u -> u.rr().cache()).toList());
        Set<String> brokenAfter = References.notFound(after);
        // everything has been encoded and read back before the first file is replaced
        if (!dryRun) {
            for (Encoded e : encoded) {
                writeVerifiedDex(e.path(), e.bytes(), "patch");
            }
        }

        List<Object> opResults = new ArrayList<>();
        boolean anyZero = false;
        boolean headerMissed = false;
        for (Map<String, Object> op : ops) {
            // F-16: per-op matched — two same-type ops report their own
            // counts, and definition renames (which only bump rename-def)
            // are counted for the op that requested them
            int matched = rewriter.matchedByOp.getOrDefault(op, 0);
            Map<String, Object> opResult = Json.obj("op", String.valueOf(op.get("op")), "matched", matched);
            List<String> notSelected = rewriter.leftAlone.get(op);
            if (notSelected != null) {
                // F-49: same-named methods this op's .method header did not select
                opResult.put("left_alone", notSelected);
            }
            anyZero |= matched == 0;
            headerMissed |= matched == 0 && notSelected != null;
            rewriter.report(op, opResult);
            if (dryRun) {
                Set<String> affected = rewriter.affected.getOrDefault(op, Set.of());
                opResult.put("affected", affected.stream().limit(MAX_AFFECTED).toList());
                opResult.put("affected_total", affected.size());
            }
            opResults.add(opResult);
        }
        ReadResult one = units.get(0).rr();
        Map<String, Object> out = Json.obj("in", input, "out", target);
        if (dryRun) {
            out.put("dry_run", true);
        }
        if (apk) {
            List<Object> written = new ArrayList<>();
            for (Encoded e : encoded) {
                written.add(Json.obj("dex", e.entry(), "path", e.path(),
                        "version_from", e.from().name(), "version_to", e.to().name()));
            }
            out.put("changed", written);
        } else {
            out.put("version_from", one.version().name());
            out.put("version_to", writeVersion(one.version()).name());
        }
        out.put("ops", opResults);
        if (anyZero) {
            out.put("note", "matched=0 means the op found nothing — check class/method names"
                    + (headerMissed ? "; a replace-method-body block's .method header must name "
                    + "the signature of the method it replaces (see left_alone)" : ""));
        }
        // one the input already had is not new, under the name the pass gave it
        Set<String> added = new TreeSet<>(brokenAfter);
        brokenBefore.forEach(key -> added.remove(rewriter.rewrittenRefs.getOrDefault(key, key)));
        if (!added.isEmpty()) {
            out.put("new_unresolved_references", Json.obj(
                    "before", brokenBefore.size(), "after", brokenAfter.size(), "new", added.size(),
                    "sample", added.stream().limit(References.SAMPLE).toList(),
                    "message", "the patched dex refers to members its own classes no longer have — "
                            + "check the ops before using it"));
        }
        Map<String, Object> stale = referencesToRenamedClasses(rewriter, after);
        if (stale != null) {
            out.put("references_to_renamed_classes", stale);
        }
        Map<String, Object> gone = deletedButReferenced(rewriter, after);
        if (gone != null) {
            out.put("references_to_deleted_classes", gone);
        }
        if (!scans.isEmpty()) {
            attachScan(out, aggregateScans(scans, scans.get(0).readApi(), scans.get(0).readArt()), overridden);
        }
        return out;
    }

    /**
     * The classes the delete-class ops removed that the output still names, and
     * the member references into them, or null when there are none. A deletion
     * may be meant (dead code), so this is a report, not a refusal.
     */
    /**
     * References left pointing at a class this pass renamed away, or null when there are none.
     *
     * <p>The pass rewrites every reference the input held, so one that still
     * names an old name came from smali text inserted verbatim — an add-class,
     * add-method or replace-method-body body naming a class the same ops file
     * renames. That code calls a class the output does not define.
     */
    private static Map<String, Object> referencesToRenamedClasses(OpRewriter rewriter,
                                                                  List<DexIO.DexReaderCache> after) {
        if (rewriter.renamedAway.isEmpty()) {
            return null;
        }
        Set<String> defined = new HashSet<>();
        after.forEach(dex -> dex.getClassHeaders()
                .forEach(cls -> defined.add(cls.getType().getName())));
        Set<String> stale = new TreeSet<>();
        for (DexIO.DexReaderCache dex : after) {
            for (TypeId type : dex.getTypes()) {
                TypeId base = type.isArray() ? type.baseType() : type;
                String name = base.getName();
                // an old name a later op put back is not stale
                if (rewriter.renamedAway.containsKey(name) && !defined.contains(name)) {
                    stale.add(name);
                }
            }
        }
        if (stale.isEmpty()) {
            return null;
        }
        List<Object> pairs = new ArrayList<>();
        for (String old : stale) {
            pairs.add(Json.obj("referenced", old, "renamed_to", rewriter.renamedAway.get(old)));
        }
        return Json.obj(
                "severity", "warning",
                "classes", pairs,
                "message", "smali text this patch added still names a class the same ops file "
                        + "renamed, and the output does not define that name — the inserted code "
                        + "is not rewritten by the rename, so it fails at run time unless it is "
                        + "never reached; write the new name in the smali");
    }

    private static Map<String, Object> deletedButReferenced(OpRewriter rewriter, List<DexIO.DexReaderCache> after) {
        Set<TypeId> deleted = new HashSet<>(rewriter.deleted);
        // an added class or a class renamed onto the name takes its place
        after.forEach(dex -> dex.getClassHeaders().forEach(cls -> deleted.remove(cls.getType())));
        if (deleted.isEmpty()) {
            return null;
        }
        Set<String> classes = new TreeSet<>();
        Set<String> members = new TreeSet<>();
        for (DexIO.DexReaderCache dex : after) {
            for (TypeId type : dex.getTypes()) {
                TypeId base = type.isArray() ? type.baseType() : type;
                if (deleted.contains(base)) {
                    classes.add(base.getName());
                }
            }
            for (MethodId id : dex.getMethods()) {
                if (deleted.contains(id.getDeclaringClass())) {
                    members.add(References.key(id));
                }
            }
            for (FieldId id : dex.getFields()) {
                if (deleted.contains(id.getDeclaringClass())) {
                    members.add(References.key(id));
                }
            }
        }
        if (classes.isEmpty()) {
            return null;
        }
        return Json.obj("classes", new ArrayList<>(classes), "members", members.size(),
                "sample", members.stream().limit(References.SAMPLE).toList(),
                "message", "the patched dex still refers to classes the ops deleted — they fail at run time "
                        + "unless that code is never reached");
    }

    static final List<String> OPS = List.of("replace-const-string", "rename", "retarget-invoke", "flip-flags",
            "replace-method-body", "return-constant", "add-method", "add-class", "delete-class");

    /** How many affected methods a dry run lists per op. */
    private static final int MAX_AFFECTED = 50;

    record Encoded(String entry, String path, DexVersion from, DexVersion to, byte[] bytes) {
    }

    /**
     * cdex 001 is Android 9 (API 28) era ART output — it goes out as DEX037
     * (introduced in API 24, covering the cdex era with room to spare). A
     * milestone (007/009/012/013) was rewritten to the modern instruction set,
     * which the milestone writers refuse, so it goes out as DEX035, like
     * `convert` and `split` output. Anything else keeps its version.
     */
    private static DexVersion writeVersion(DexVersion original) {
        return original.isCompact() ? DexVersion.DEX037
                : original.isMilestone() ? DexVersion.DEX035 : original;
    }

    /**
     * Class names in ops are matched dotted; a descriptor means the same class.
     * A new class name in slash form is made dotted too, so the check for a
     * name that is already taken sees it.
     */
    static void normalizeClassNames(Map<String, Object> op) {
        op.computeIfPresent("class", (k, v) -> dottedName(String.valueOf(v)));
        op.computeIfPresent("to_class", (k, v) -> dottedName(String.valueOf(v)));
        if ("class".equals(op.get("target"))) {
            op.computeIfPresent("new_name", (k, v) -> dottedName(String.valueOf(v)).replace('/', '.'));
        }
    }

    /**
     * A name an op writes must be one the dex format allows in *version*, the oldest the patch
     * writes: a rename's new name, and the class retarget-invoke sends the calls to.
     */
    static void checkNewName(Map<String, Object> op, DexVersion version) {
        boolean retarget = "retarget-invoke".equals(op.get("op"));
        if (!retarget && !"rename".equals(op.get("op"))) {
            return;
        }
        String key = retarget ? "to_class" : "new_name";
        String name = String.valueOf(op.get(key));
        String problem = switch (retarget ? "class" : String.valueOf(op.get("target"))) {
            case "class" -> DexNames.forClass(name, version);
            case "method" -> DexNames.forMethod(name, version);
            default -> DexNames.forField(name, version);
        };
        if (problem != null) {
            throw new UsageException(op.get("op") + " " + key + " " + show(name) + " " + problem);
        }
    }

    static void requireOp(Map<String, Object> op) {
        Object type = op.get("op");
        if (type == null) {
            throw new UsageException("op missing 'op' field (supported: " + String.join(", ", OPS) + ")");
        }
        if (!OPS.contains(type)) {
            throw new UsageException("unknown op '" + type + "' (supported: " + String.join(", ", OPS) + ")");
        }
        if (op.containsKey("descriptor")) {
            reqString(op, "descriptor", String.valueOf(type));
        }
        requireOpFields(op, String.valueOf(type));
    }

    /**
     * C2: an op with a missing required field used to slip through as a
     * silent no-op that still reported matched — or worse, wrote the literal
     * string "null" into the dex (reproduced: rename without new_name put
     * "null" in the string table with rc=0). Required fields are validated
     * up front as usage errors (exit 2).
     */
    static void requireOpFields(Map<String, Object> op, String type) {
        switch (type) {
            case "replace-const-string" -> {
                reqString(op, "old", type);
                reqString(op, "new", type);
            }
            case "rename" -> {
                Object target = op.get("target");
                if (!(target instanceof String t) || !List.of("class", "method", "field").contains(t)) {
                    throw new UsageException("rename needs 'target' of class|method|field, got " + show(target));
                }
                reqString(op, "class", type);
                reqString(op, "new_name", type);
                if (!"class".equals(t)) {
                    reqString(op, "name", type);
                }
            }
            case "retarget-invoke" -> {
                reqString(op, "class", type);
                reqString(op, "name", type);
                reqString(op, "to_class", type);
            }
            case "flip-flags" -> {
                reqString(op, "class", type);
                if (op.containsKey("method") && op.containsKey("field")) {
                    throw new UsageException("flip-flags takes 'method' or 'field', not both");
                }
                if (!op.containsKey("set") && !op.containsKey("clear")) {
                    throw new UsageException("flip-flags needs 'set' or 'clear' (a JSON array of flag names)");
                }
                reqFlagList(op, "set", type);
                reqFlagList(op, "clear", type);
            }
            case "replace-method-body" -> {
                reqString(op, "class", type);
                reqString(op, "method", type);
                reqString(op, "smali", type);
            }
            case "return-constant" -> {
                reqString(op, "class", type);
                reqString(op, "method", type);
            }
            case "add-method" -> {
                reqString(op, "class", type);
                reqString(op, "smali", type);
            }
            case "add-class" -> {
                reqString(op, "smali", type);
                if (op.containsKey("dex")) {
                    reqString(op, "dex", type);
                }
            }
            case "delete-class" -> reqString(op, "class", type);
            default -> throw new IllegalStateException("unreachable: " + type);
        }
    }

    /** A required string field; missing or non-string is a usage error. */
    static void reqString(Map<String, Object> op, String key, String type) {
        if (!op.containsKey(key)) {
            throw new UsageException(type + " needs '" + key + "'");
        }
        if (!(op.get(key) instanceof String)) {
            throw new UsageException(type + " field '" + key + "' must be a string, got "
                    + show(op.get(key)));
        }
    }

    /** flip-flags set/clear must be lists of strings when present. */
    static void reqFlagList(Map<String, Object> op, String key, String type) {
        if (!op.containsKey(key)) {
            return;
        }
        if (!(op.get(key) instanceof List<?> list)
                || list.stream().anyMatch(f -> !(f instanceof String))) {
            throw new UsageException(type + " field '" + key + "' must be a JSON array of flag names");
        }
        // a misspelt flag used to fail only when the op matched something, so
        // an op on a missing class reported matched 0 and hid the typo
        for (Object flag : list) {
            OpRewriter.flagValue((String) flag);
        }
    }

    /** Short rendering of an offending JSON value for usage messages. */
    static String show(Object value) {
        if (value == null) {
            return "nothing";
        }
        String s = Json.encode(value);
        return s.length() > 40 ? s.substring(0, 40) + "…" : s;
    }
}
