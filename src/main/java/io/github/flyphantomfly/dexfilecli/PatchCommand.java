package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexVersion;
import com.v7878.dex.immutable.Dex;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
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
                                     boolean allowAmbiguous) {
        byte[] data = readFile(input);
        String opsJson;
        try {
            opsJson = Files.readString(Path.of(opsPath), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UsageException("cannot read ops file '" + opsPath + "': " + e.getMessage());
        }
        Object parsedOps = Json.parse(opsJson);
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

        ReadResult rr = readAny(data, apiOverride, era, true);
        requireSingleDex(rr, "patch");
        Dex source = toModernIfNeeded(rr.version(), rr.dex());
        OpRewriter rewriter = new OpRewriter(ops, source.getClasses());
        Dex patched = rewriter.rewriteDex(source);

        DexVersion original = rr.version();
        // cdex 001 is Android 9 (API 28) era ART output — rewrite it to DEX037
        // (introduced in API 24, covering the cdex era with room to spare)
        // rather than dropping to 035.
        // A milestone (007/009/012/013) was rewritten to the modern instruction
        // set above (toModernIfNeeded), and the milestone writers refuse modern
        // opcodes such as invoke-static, so writing it back as its own version
        // failed for any method that calls another. It goes out as DEX035, the
        // same target `convert` and `split` use for milestone input.
        DexVersion target = original.isCompact() ? DexVersion.DEX037
                : original.isMilestone() ? DexVersion.DEX035 : original;
        WriteOpts wo = writeOptionsEx(target, apiOverride, era);
        String path = outPath != null ? outPath : input; // .bak is the Python side's job
        // the guard compares the READ interpretation against the write options —
        // the scanned model is what was read, before the ops touched it
        OdexScan scan = scanModel(rr.dex(), rr.version(), rr.api(), era);
        boolean overridden = guardAmbiguousWrite(scan, wo, allowAmbiguous, "patch");
        // F-15: writeDex verifies its own output (writes to a staging
        // sibling, reads it back with the deep reader, and only then moves
        // it onto the target) — a patch whose model is invalid (e.g. a
        // method left NATIVE/ABSTRACT while carrying code) fails with a
        // structured error and leaves the target untouched.
        Set<String> brokenBefore = References.notFound(rr.cache().getClasses(), rr.cache());
        ReadResult written = writeDex(path, wo.opts(), patched, rr.version(),
                scan.ambiguousOps(), scan.ambiguousBytes(), "patch");
        Set<String> brokenAfter = References.notFound(written.cache().getClasses(), written.cache());

        List<Object> opResults = new ArrayList<>();
        for (int i = 0; i < ops.size(); i++) {
            Map<String, Object> op = ops.get(i);
            String type = String.valueOf(op.get("op"));
            // F-16: per-op matched — two same-type ops report their own
            // counts, and definition renames (which only bump rename-def)
            // are counted for the op that requested them
            Map<String, Object> opResult = Json.obj("op", type, "matched",
                    rewriter.matchedByOp.getOrDefault(op, 0));
            List<String> notSelected = rewriter.leftAlone.get(op);
            if (notSelected != null) {
                // F-49: same-named methods this op's .method header did not select
                opResult.put("left_alone", notSelected);
            }
            opResults.add(opResult);
        }
        boolean anyZero = opResults.stream().anyMatch(
                r -> ((Number) ((Map<String, Object>) r).getOrDefault("matched", 0)).longValue() == 0);
        boolean headerMissed = opResults.stream().anyMatch(
                r -> ((Number) ((Map<String, Object>) r).getOrDefault("matched", 0)).longValue() == 0
                        && ((Map<String, Object>) r).containsKey("left_alone"));
        Map<String, Object> out = Json.obj(
                "in", input,
                "out", path,
                "version_from", original.name(),
                "version_to", target.name(),
                "ops", opResults);
        if (anyZero) {
            out.put("note", "matched=0 means the op found nothing — check class/method names"
                    + (headerMissed ? "; a replace-method-body block's .method header must name "
                    + "the signature of the method it replaces (see left_alone)" : ""));
        }
        if (brokenAfter.size() > brokenBefore.size()) {
            Set<String> added = new TreeSet<>(brokenAfter);
            added.removeAll(brokenBefore);
            out.put("new_unresolved_references", Json.obj(
                    "before", brokenBefore.size(), "after", brokenAfter.size(),
                    "sample", added.stream().limit(References.SAMPLE).toList(),
                    "message", "the patched dex refers to members its own classes no longer have — "
                            + "check the ops before using it"));
        }
        attachScan(out, scan, overridden);
        return out;
    }

    /** Class names in ops are matched dotted; a descriptor means the same class. */
    static void normalizeClassNames(Map<String, Object> op) {
        op.computeIfPresent("class", (k, v) -> dottedName(String.valueOf(v)));
        op.computeIfPresent("to_class", (k, v) -> dottedName(String.valueOf(v)));
        if ("class".equals(op.get("target"))) {
            op.computeIfPresent("new_name", (k, v) -> dottedName(String.valueOf(v)));
        }
    }

    static void requireOp(Map<String, Object> op) {
        Object type = op.get("op");
        if (type == null) {
            throw new UsageException("op missing 'op' field (supported: replace-const-string, rename, "
                    + "retarget-invoke, flip-flags, replace-method-body)");
        }
        List.of("replace-const-string", "rename", "retarget-invoke", "flip-flags", "replace-method-body")
                .stream().filter(t -> t.equals(type)).findAny()
                .orElseThrow(() -> new UsageException("unknown op '" + type + "' (supported: "
                        + "replace-const-string, rename, retarget-invoke, flip-flags, replace-method-body)"));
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
