package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.Opcodes;
import com.v7878.dex.Opcode;
import com.v7878.dex.DexVersion;
import com.v7878.dex.ReadOptions;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.bytecode.Instruction;
import io.github.flyphantomfly.dexfilecli.Commands.AmbiguousOdexException;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;

/** Era-ambiguous odex opcodes: detection, and the refusal to re-encode them under another era. */
final class OdexGuard {

    private OdexGuard() {
    }

    //
    // Within ONE option set a byte has exactly one claimant; ambiguity is
    // ACROSS option sets: the same byte decodes as different instructions
    // depending on the reader's api / art-vs-dalvik era, and the file carries
    // no runtime-era info, so our interpretation guess decides the meaning.
    // Example: 0xed is THROW_VERIFICATION_ERROR (dalvik, api >= 5) and
    // IPUT_CHAR_QUICK (api 23-30) — same size, unrelated semantics.

    static final Map<DexVersion, Map<Integer, List<String>>> AMBIGUOUS_BYTES = new ConcurrentHashMap<>();
    static final Map<DexVersion, Map<String, List<Integer>>> CLAIMANT_BYTES = new ConcurrentHashMap<>();

    static void buildAmbiguity(DexVersion version) {
        AMBIGUOUS_BYTES.computeIfAbsent(version, v -> {
            Map<Integer, Set<String>> union = new TreeMap<>();
            for (int api = v.getMinApi(); api <= Math.min(v.getMaxApi(), 37); api++) {
                for (boolean art : new boolean[]{false, true}) {
                    for (boolean expanded : new boolean[]{false, true}) {
                        for (boolean lambda : new boolean[]{false, api >= 24 && api <= 25}) {
                            Opcodes table;
                            try {
                                ReadOptions opts = ReadOptions.defaultOptions().withTargetApi(api)
                                        .withTargetForArt(art).withOdexInstructions(true)
                                        .withExpandedInstructions(expanded)
                                        .withLambdaInstructions(lambda);
                                opts.validate();
                                v.checkApi(api);
                                table = Opcodes.of(v, opts);
                            } catch (RuntimeException e) {
                                continue; // combination invalid for this version
                            }
                            for (int value = 0; value <= 0xFF; value++) {
                                try {
                                    Opcode op = table.getOpcodeByValue(value);
                                    union.computeIfAbsent(value, k -> new TreeSet<>()).add(op.name());
                                } catch (RuntimeException e) {
                                    // value has no active claimant under this option set
                                }
                            }
                        }
                    }
                }
            }
            union.values().removeIf(names -> names.size() <= 1);
            Map<Integer, List<String>> bytes = new TreeMap<>();
            Map<String, List<Integer>> byName = new TreeMap<>();
            for (var e : union.entrySet()) {
                bytes.put(e.getKey(), List.copyOf(e.getValue()));
                for (String name : e.getValue()) {
                    byName.computeIfAbsent(name, k -> new ArrayList<>()).add(e.getKey());
                }
            }
            CLAIMANT_BYTES.put(v, Map.copyOf(byName));
            return Map.copyOf(bytes);
        });
    }

    /** The ambiguous byte set for a version (built once, cached). */
    static Set<Integer> ambiguousBytes(DexVersion version) {
        buildAmbiguity(version);
        return AMBIGUOUS_BYTES.get(version).keySet();
    }

    /** The opcodes that claim the same byte as this one, under other option sets. */
    static List<String> alternativeClaimants(Opcode op, DexVersion version) {
        buildAmbiguity(version);
        List<String> out = new ArrayList<>();
        for (int b : CLAIMANT_BYTES.get(version).getOrDefault(op.name(), List.of())) {
            for (String name : AMBIGUOUS_BYTES.get(version).get(b)) {
                if (!name.equals(op.name()) && !out.contains(name)) {
                    out.add(name);
                }
            }
        }
        return out;
    }

    static boolean readArtOf(int readApi, String era) {
        return era != null ? era.equals("art") : readApi > 20;
    }

    record OdexScan(int odexInstructions, int ambiguousOdexInstructions,
                    List<Integer> ambiguousBytes, List<String> ambiguousOps,
                    List<String> alternatives, int readApi, boolean readArt) {
        Map<String, Object> toJson() {
            Map<String, Object> m = Json.obj("odex_instructions", odexInstructions,
                    "ambiguous_odex_instructions", ambiguousOdexInstructions,
                    "read_api", readApi, "read_art", readArt);
            if (!ambiguousBytes.isEmpty()) {
                m.put("ambiguous_bytes", ambiguousBytes.stream()
                        .map(b -> String.format("0x%02x", b)).toList());
            }
            return m;
        }
    }

    /** Walks every instruction of the model and classifies odex/ambiguity. */
    static OdexScan scanModel(Dex dex, DexVersion version, int readApi, String era) {
        boolean readArt = era != null ? era.equals("art") : readApi > 20;
        buildAmbiguity(version);
        Opcodes readTable = Opcodes.of(version, readOptions(version, readApi, era));
        int odex = 0, amb = 0;
        Set<Integer> bytes = new TreeSet<>();
        Set<String> ops = new TreeSet<>();
        Set<String> alts = new TreeSet<>();
        for (ClassDef c : dex.getClasses()) {
            for (MethodDef m : c.getMethods()) {
                if (m.getImplementation() == null) {
                    continue;
                }
                for (Instruction ins : m.getImplementation().getInstructions()) {
                    Opcode op = ins.getOpcode();
                    if (op.odexOnly()) {
                        odex++;
                    }
                    int value;
                    try {
                        value = readTable.getOpcodeValue(op);
                    } catch (RuntimeException e) {
                        continue; // not claimable under the read table
                    }
                    if (AMBIGUOUS_BYTES.get(version).containsKey(value)) {
                        amb++;
                        bytes.add(value);
                        ops.add(op.name());
                        alts.addAll(alternativeClaimants(op, version));
                    }
                }
            }
        }
        return new OdexScan(odex, amb, List.copyOf(bytes), List.copyOf(ops),
                List.copyOf(alts), readApi, readArt);
    }

    static OdexScan aggregateScans(List<OdexScan> scans, int readApi, boolean readArt) {
        int odex = 0, amb = 0;
        Set<Integer> bytes = new TreeSet<>();
        Set<String> ops = new TreeSet<>();
        Set<String> alts = new TreeSet<>();
        for (OdexScan s : scans) {
            odex += s.odexInstructions();
            amb += s.ambiguousOdexInstructions();
            bytes.addAll(s.ambiguousBytes());
            ops.addAll(s.ambiguousOps());
            alts.addAll(s.alternatives());
        }
        return new OdexScan(odex, amb, List.copyOf(bytes), List.copyOf(ops),
                List.copyOf(alts), readApi, readArt);
    }

    /** Adds the scan keys/note/warning to a result entry; only gains keys. */
    static void attachScan(Map<String, Object> entry, OdexScan scan, boolean overridden) {
        if (scan.odexInstructions() > 0) {
            entry.put("odex_instructions", scan.odexInstructions());
        }
        if (scan.ambiguousOdexInstructions() > 0) {
            entry.putAll(scan.toJson());
            if (overridden) {
                entry.put("warning", ambiguousNote(scan.readApi(), scan.readArt(),
                        String.join(", ", scan.ambiguousOps()), hexBytes(scan.ambiguousBytes())));
            }
        } else if (scan.odexInstructions() > 0) {
            entry.put("note", ODEX_NOTE);
        }
    }

    static String hexBytes(List<Integer> bytes) {
        StringBuilder sb = new StringBuilder();
        for (int b : bytes) {
            sb.append(sb.isEmpty() ? "" : ", ").append(String.format("0x%02x", b));
        }
        return sb.toString();
    }

    /**
     * Safe-by-default write guard: a model read under one interpretation
     * (api/art) must not be re-encoded under a different one when it carries
     * era-ambiguous odex instructions — the same bytes decode as different
     * instructions per era, so the write would silently change their meaning.
     * Same interpretation => allowed (the count is reported in the JSON);
     * --allow-ambiguous-odex proceeds with an explicit warning.
     */
    static boolean guardAmbiguousWrite(OdexScan scan, WriteOpts wo,
                                               boolean allowAmbiguous, String command) {
        if (scan == null || scan.ambiguousOdexInstructions() == 0) {
            return false;
        }
        // strict: ANY api or art difference from the read interpretation can flip
        // an ambiguous byte's meaning (the claimants' api windows differ), so the
        // write is refused unless the interpretation matches exactly
        if (wo.api() == scan.readApi() && wo.art() == scan.readArt()) {
            return false; // same interpretation — meaning preserved
        }
        String msg = "ambiguous odex instructions in " + command + ": "
                + scan.ambiguousOdexInstructions() + " instruction(s) decode as ["
                + String.join(", ", scan.ambiguousOps()) + "] at byte(s) "
                + hexBytes(scan.ambiguousBytes())
                + " under the read interpretation (api " + scan.readApi() + ", "
                + (scan.readArt() ? "art" : "dalvik") + "); writing under api " + wo.api()
                + ", " + (wo.art() ? "art" : "dalvik") + " would change their meaning "
                + "(the same bytes also decode as: "
                + String.join(", ", scan.alternatives()) + "). Pin --era to match the "
                + "file's runtime era, or pass --allow-ambiguous-odex to proceed anyway";
        if (allowAmbiguous) {
            return true; // caller attaches the warning to its JSON
        }
        throw new AmbiguousOdexException(msg);
    }

    static String ambiguousNote(int readApi, boolean readArt, String ops, String bytes) {
        return ambiguousNote("api " + readApi + " (" + (readArt ? "art" : "dalvik") + ")", ops, bytes);
    }

    /** C4: interpretations variant — merges may read ambiguous inputs at several interpretations. */
    static String ambiguousNote(String interpretation, String ops, String bytes) {
        return "era-ambiguous odex opcodes present (" + ops + " at byte" + (bytes.contains(",") ? "s" : "")
                + " " + bytes + "): the same bytes decode as different instructions under "
                + "dalvik- vs art-era interpretations; the ambiguous input(s) were read at "
                + interpretation + " — writing under a different api/era changes their meaning "
                + "silently; pin --era or pass --allow-ambiguous-odex";
    }

    static final String ODEX_NOTE =
            "non-ambiguous odex opcodes are written verbatim — the on-device runtime "
                    + "accepts them; analysis tools may not resolve quickened references "
                    + "(DexFile's own smali printer handles odex/legacy/expanded opcodes)";
}
