package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.FieldId;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.TypeId;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

/** The validate subcommand. */
final class ValidateCommand {

    private ValidateCommand() {
    }

    static Map<String, Object> validate(String input, Integer apiOverride, Integer maxIssues, String era) {
        // every dex of an APK or container is one classpath, as at runtime
        List<DexUnit> units = load(input, apiOverride, era, true, null);
        List<ClassDef> classes = new ArrayList<>();
        Map<ClassDef, String> dexOf = new IdentityHashMap<>();
        Set<MethodId> methodIds = new LinkedHashSet<>();
        Set<FieldId> fieldIds = new LinkedHashSet<>();
        List<OdexScan> scans = new ArrayList<>();
        for (DexUnit unit : units) {
            ReadResult rr = unit.rr();
            for (ClassDef cls : toModernIfNeeded(rr.version(), rr.dex()).getClasses()) {
                classes.add(cls);
                if (unit.dex() != null) {
                    dexOf.put(cls, unit.dex());
                }
            }
            methodIds.addAll(rr.cache().getMethods());
            fieldIds.addAll(rr.cache().getFields());
            scans.add(scanModel(rr.dex(), rr.version(), rr.api(), era));
        }

        List<Object> headerIssues = new ArrayList<>();
        List<Object> headerSkipped = new ArrayList<>();
        for (DexUnit unit : units) {
            ReadResult rr = unit.rr();
            // only a dex that is the whole file or entry says how long it should be
            boolean whole = rr.headerOffset() == 0 && !rr.version().isDexContainer();
            List<Object> rows = DexHeader.mismatches(unit.data(), rr.headerOffset(), rr.version(),
                    whole ? unit.data().length : -1);
            if (rows == null) {
                headerSkipped.add(unit.label(Json.obj("version", rr.version().name(),
                        "reason", "a cdex checksum also covers data shared with other dexes")));
                continue;
            }
            for (Object row : rows) {
                @SuppressWarnings("unchecked")
                Map<String, Object> labelled = (Map<String, Object>) row;
                headerIssues.add(unit.label(labelled));
            }
        }

        List<Object> mapIssues = new ArrayList<>();
        List<Object> mapSkipped = new ArrayList<>();
        for (DexUnit unit : units) {
            ReadResult rr = unit.rr();
            if (!SectionMap.supports(rr.version())) {
                mapSkipped.add(unit.label(Json.obj("version", rr.version().name(), "reason", rr.version().isCompact()
                        ? "a cdex keeps its data in a section other dexes share" : "this version has no section map")));
                continue;
            }
            for (Object row : SectionMap.check(unit.data(), rr.headerOffset(), rr.version())) {
                @SuppressWarnings("unchecked")
                Map<String, Object> labelled = (Map<String, Object>) row;
                mapIssues.add(unit.label(labelled));
            }
        }

        // self-contained classpath: only the input's own classes are known.
        // A hierarchy that leaves the dex makes resolution non-determinable
        // (Result.exact() == false) — those references are counted as
        // unknown, never reported as broken.
        Map<TypeId, ClassDef> byType = new LinkedHashMap<>();
        for (ClassDef cls : classes) {
            byType.putIfAbsent(cls.getType(), cls);
        }
        com.v7878.dex.analysis.ClassPath cp =
                new com.v7878.dex.analysis.ClassPath(byType::get);

        List<Object> issues = new ArrayList<>();
        int cap = maxIssues != null ? maxIssues : 200;
        if (cap <= 0) {
            throw new UsageException("--max-issues must be positive");
        }
        int issueTotal = mapIssues.size();
        issues.addAll(mapIssues.subList(0, Math.min(cap, issueTotal)));
        int classesChecked = 0;
        int methodsAnalyzed = 0;
        int duplicates = 0;

        Set<TypeId> seenTypes = new java.util.HashSet<>();
        for (ClassDef cls : classes) {
            if (seenTypes.add(cls.getType())) {
                continue;
            }
            duplicates++;
            issueTotal++;
            if (issues.size() < cap) {
                issues.add(Json.obj("severity", "error", "kind", "duplicate_class",
                        "class", cls.getType().getName(),
                        "message", "class defined more than once"
                                + (dexOf.containsKey(cls) ? " (again in " + dexOf.get(cls) + ")" : "")));
            }
        }

        for (ClassDef cls : classes) {
            classesChecked++;
            String cname = cls.getType().getName();
            if (cls.getSuperclass() != null && byType.containsKey(cls.getSuperclass())
                    && byType.get(cls.getSuperclass()).isInterface()) {
                issueTotal++;
                if (issues.size() < cap) {
                    issues.add(Json.obj("severity", "error", "kind", "super_is_interface",
                            "class", cname,
                            "message", "superclass " + cls.getSuperclass().getName()
                                    + " is an interface"));
                }
            }
            for (MethodDef m : cls.getMethods()) {
                if (m.getImplementation() == null) {
                    continue;
                }
                try {
                    com.v7878.dex.analysis.AnalyzedMethod.analyze(
                            cls.getType(), m,
                            com.v7878.dex.analysis.AnalysisOptions.defaultOptions());
                    methodsAnalyzed++;
                } catch (com.v7878.dex.analysis.AnalysisException e) {
                    issueTotal++;
                    if (issues.size() < cap) {
                        issues.add(Json.obj("severity", "error", "kind", "analysis_failed",
                                "class", cname, "method", m.getName(),
                                "descriptor", m.getProto().getDescriptor(),
                                "message", String.valueOf(e.getMessage())));
                    }
                } catch (RuntimeException e) {
                    issueTotal++;
                    if (issues.size() < cap) {
                        issues.add(Json.obj("severity", "warning", "kind", "analysis_skipped",
                                "class", cname, "method", m.getName(),
                                "message", String.valueOf(e.getMessage())));
                    }
                }
            }
        }

        // Member-reference resolution for ids whose declaring class is in this
        // dex. Only exact results are diagnostics: an inexact result means the
        // hierarchy (usually the framework) leaves the classpath, so the real
        // runtime could resolve it — counted as unknown, not broken.
        int refsChecked = 0;
        int refsResolved = 0;
        int refsUnknown = 0;
        int refErrors = 0;
        References refs = new References(byType);
        List<Object> notFound = new ArrayList<>();
        int notFoundTotal = 0;
        for (MethodId mid : methodIds) {
            if (!byType.containsKey(mid.getDeclaringClass())) {
                continue;
            }
            refsChecked++;
            try {
                var r = cp.resolveMethod(mid);
                if (!r.exact()) {
                    References.Lookup found = refs.lookup(mid);
                    if (found == References.Lookup.MISSING) {
                        refErrors++;
                        issueTotal++;
                        if (issues.size() < cap) {
                            issues.add(Json.obj("severity", "error", "kind", "unresolved_method",
                                    "class", mid.getDeclaringClass().getName(),
                                    "method", mid.getName(),
                                    "message", "NO_SUCH_METHOD: " + References.key(mid)
                                            + " is declared nowhere in its hierarchy"));
                        }
                        continue;
                    }
                    refsUnknown++;
                    if (found == References.Lookup.NOT_IN_FILE) {
                        notFoundTotal++;
                        if (notFound.size() < References.SAMPLE) {
                            notFound.add(References.key(mid));
                        }
                    }
                    continue;
                }
                if (r.error() == com.v7878.dex.analysis.ClassPath.ResolutionError.NONE) {
                    refsResolved++;
                    continue;
                }
                refErrors++;
                issueTotal++;
                if (issues.size() < cap) {
                    issues.add(Json.obj("severity", "error", "kind", "unresolved_method",
                            "class", mid.getDeclaringClass().getName(),
                            "method", mid.getName(),
                            "message", r.error() + (r.message() != null
                                    ? ": " + r.message() : "")));
                }
            } catch (RuntimeException e) {
                issueTotal++;
                if (issues.size() < cap) {
                    issues.add(Json.obj("severity", "warning", "kind", "resolution_skipped",
                            "class", mid.getDeclaringClass().getName(), "method", mid.getName(),
                            "message", String.valueOf(e.getMessage())));
                }
            }
        }
        for (FieldId fid : fieldIds) {
            if (!byType.containsKey(fid.getDeclaringClass())) {
                continue;
            }
            refsChecked++;
            try {
                var r = cp.resolveField(fid);
                if (!r.exact()) {
                    References.Lookup found = refs.lookup(fid);
                    if (found == References.Lookup.MISSING) {
                        refErrors++;
                        issueTotal++;
                        if (issues.size() < cap) {
                            issues.add(Json.obj("severity", "error", "kind", "unresolved_field",
                                    "class", fid.getDeclaringClass().getName(),
                                    "field", fid.getName(),
                                    "message", "NO_SUCH_FIELD: " + References.key(fid)
                                            + " is declared nowhere in its hierarchy"));
                        }
                        continue;
                    }
                    refsUnknown++;
                    if (found == References.Lookup.NOT_IN_FILE) {
                        notFoundTotal++;
                        if (notFound.size() < References.SAMPLE) {
                            notFound.add(References.key(fid));
                        }
                    }
                    continue;
                }
                if (r.error() == com.v7878.dex.analysis.ClassPath.ResolutionError.NONE) {
                    refsResolved++;
                    continue;
                }
                refErrors++;
                issueTotal++;
                if (issues.size() < cap) {
                    issues.add(Json.obj("severity", "error", "kind", "unresolved_field",
                            "class", fid.getDeclaringClass().getName(),
                            "field", fid.getName(),
                            "message", r.error() + (r.message() != null
                                    ? ": " + r.message() : "")));
                }
            } catch (RuntimeException e) {
                issueTotal++;
                if (issues.size() < cap) {
                    issues.add(Json.obj("severity", "warning", "kind", "resolution_skipped",
                            "class", fid.getDeclaringClass().getName(), "field", fid.getName(),
                            "message", String.valueOf(e.getMessage())));
                }
            }
        }

        boolean truncated = issueTotal > issues.size();
        boolean ok = issueTotal == 0;
        Map<String, Object> out = Json.obj(
                "file", input,
                "version", units.get(0).rr().version().name(),
                "dex_count", units.size(),
                "classes_checked", classesChecked,
                "methods_analyzed", methodsAnalyzed,
                "references_checked", refsChecked,
                "references_resolved", refsResolved,
                "references_unknown", refsUnknown,
                "reference_errors", refErrors,
                "missing_in_known_class", notFoundTotal,
                "duplicate_classes", duplicates,
                "issues_total", issueTotal,
                "issues_shown", issues.size(),
                "truncated", truncated,
                "issues", issues,
                "ok", ok,
                "note", "self-contained classpath: references whose hierarchy leaves the input "
                        + "(framework classes) are counted as unknown, not flagged; "
                        + "diagnostics from DexFile's ClassPath/analysis package — the "
                        + "dex-level analog of smali_diagnostics");
        if (notFoundTotal > 0) {
            out.put("missing_in_known_class_sample", notFound);
            out.put("missing_in_known_class_note", "the class is in this file and does not have the member; it is "
                    + "either inherited from a class outside the file or a broken reference");
        }
        Map<String, Object> header = Json.obj("ok", headerIssues.isEmpty(),
                "checked", units.size() - headerSkipped.size(), "mismatches", headerIssues);
        if (!headerSkipped.isEmpty()) {
            header.put("not_checked", headerSkipped);
        }
        if (!headerIssues.isEmpty()) {
            header.put("note", "the header does not describe the bytes; this does not change ok, which is about "
                    + "linkage and code. repair fixes the header of a flat dex");
        }
        out.put("header", header);
        Map<String, Object> map = Json.obj("ok", mapIssues.isEmpty(), "checked", units.size() - mapSkipped.size());
        if (!mapSkipped.isEmpty()) {
            map.put("not_checked", mapSkipped);
        }
        if (!mapIssues.isEmpty()) {
            map.put("note", "ART refuses to load a dex whose section map does not describe it (see the bad_map issues)");
        }
        out.put("map", map);
        attachScan(out, aggregateScans(scans, scans.get(0).readApi(), scans.get(0).readArt()), false);
        return out;
    }
}
