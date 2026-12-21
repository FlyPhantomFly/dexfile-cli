package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.Opcodes;
import com.v7878.dex.Opcode;
import com.v7878.dex.DexVersion;
import com.v7878.dex.ReadOptions;
import com.v7878.dex.ReferenceType;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.FieldDef;
import com.v7878.dex.immutable.FieldId;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.MethodImplementation;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.immutable.bytecode.Instruction;
import com.v7878.dex.rewriter.DexRewriter;
import com.v7878.dex.rewriter.LegacyRewriter;
import com.v7878.dex.smali.SmaliIO;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * The dex subcommands (info, extract, convert, patch, assemble, outline,
 * split, validate, merge — {@code Main.SUBCOMMANDS} is the registry; the
 * usage text lists the same set). Every command returns one JSON object
 * (encoded by Main on stdout) and throws {@link UsageException} for bad
 * arguments; dex-format errors propagate as DexIO.NotADexFile /
 * DexIO.InvalidDexFile for Main's exit-code mapping.
 */
final class Commands {

    private Commands() {
    }

    static final class UsageException extends RuntimeException {
        UsageException(String message) {
            super(message);
        }
    }

    // ── reading: flat dex, dex 041 container, or magic-scanned wrapper ────

    record ReadResult(DexIO.DexReaderCache cache, Dex dex, DexVersion version,
                      String detected, int headerOffset, int api, String era) {
    }

    private static ReadOptions readOptions(DexVersion version, Integer apiOverride, String era) {
        int api = apiOverride != null ? apiOverride : version.getMinApi();
        boolean art = era != null ? era.equals("art") : api > 20;
        // odex instructions are always enabled: the runtime accepts every opcode it
        // supports regardless of the dex version carrying it (vova7878's guidance),
        // and the art flag must follow the api — defaultOptions() carries art=true
        // and withTargetApi() keeps it. The library accepts art from api 19
        // (FIRST_ART_TARGET) and dalvik up to api 20 (LAST_DALVIK_TARGET) —
        // levels 19 and 20 shipped both runtimes; we read them as dalvik-era.
        return ReadOptions.defaultOptions().withTargetApi(api)
                .withTargetForArt(art)
                .withOdexInstructions(true)
                .withExpandedInstructions(api >= 14 && api <= 15)
                .withLambdaInstructions(api >= 24 && api <= 25);
    }

    /**
     * Read-API ladder: odex/hiddenapi interpretation depends on targetApi, and
     * minApi alone can be too low (e.g. a standard 035 dex carrying ART markers
     * refuses targetApi=1). Try modern interpretations first; the first that
     * reads wins. With --era, only that runtime family is tried.
     */
    private static int[] apiLadder(DexVersion version, Integer apiOverride, String era) {
        if (apiOverride != null) {
            return new int[]{apiOverride};
        }
        int min = version.getMinApi();
        if (min < 1) {
            // pre-release milestones have a small api window (dex009 is M2-M3);
            // try the newest end first, then the older ones
            int max = version.getMaxApi();
            int[] out = new int[max - min + 1];
            for (int i = 0; i < out.length; i++) {
                out[i] = max - i;
            }
            return out;
        }
        if (min >= 34) {
            return new int[]{min};
        }
        int[] ladder = {34, 28, 21, 19, min};
        List<Integer> out = new ArrayList<>();
        for (int api : ladder) {
            if (api < min || out.contains(api)) {
                continue;
            }
            if (era != null && (era.equals("dalvik") ? api > 20 : api < 21)) {
                continue; // --era pins the runtime family
            }
            out.add(api);
        }
        int[] arr = new int[out.size()];
        for (int i = 0; i < arr.length; i++) {
            arr[i] = out.get(i);
        }
        return arr;
    }

    /**
     * One (offset, api) interpretation — odex instructions are always enabled
     * (see readOptions). Deep reads force full class materialization —
     * lazily-computed caches otherwise pass the header checks and blow up later
     * on real-ART cdex (legacy hidden-API bits packed into field flags,
     * quickened odex opcodes). Null = interpretation doesn't work.
     */
    private static ReadResult tryRead(byte[] data, DexVersion version, int dataOffset,
                                      int contentOffset, int api, String era, boolean deep,
                                      List<String> errors) {
        DexIO.DexReaderCache cache;
        try {
            // embedded dexes are read by slicing the buffer at the magic (data_offset)
            // — DexReader rejects a non-zero header_offset for anything but containers
            cache = DexIO.readCache(readOptions(version, api, era), data, dataOffset, 0, contentOffset);
        } catch (RuntimeException e) {
            errors.add("api " + api + ": " + e.getMessage());
            return null;
        }
        if (deep) {
            try {
                for (ClassDef cls : cache.getClasses()) {
                    cls.getFields();
                    cls.getMethods();
                }
            } catch (RuntimeException e) {
                errors.add("api " + api + ": " + e.getMessage());
                return null;
            }
        }
        String how = (dataOffset == 0 ? "flat" : "wrapped@" + Integer.toHexString(dataOffset))
                + (contentOffset != 0 ? "/content@" + Integer.toHexString(contentOffset) : "");
        return new ReadResult(cache, cacheToDex(cache), version, how, dataOffset, api, era);
    }

    private static ReadResult readAny(byte[] data, Integer apiOverride, String era, boolean deep) {
        DexVersion atZero = versionAt(data, 0);
        if (atZero != null && atZero.isDexContainer()) {
            Dex[] parts = DexIO.readDexContainer(readOptions(atZero, apiOverride, era), data, 0);
            int usedApi = apiOverride != null ? apiOverride : atZero.getMinApi();
            return new ReadResult(null, null, atZero, "container(" + parts.length + ")", 0, usedApi, era);
        }
        List<String> errors = new ArrayList<>();
        if (atZero != null) {
            for (int api : apiLadder(atZero, apiOverride, era)) {
                ReadResult rr = tryRead(data, atZero, 0, 0, api, era, deep, errors);
                if (rr != null) {
                    return rr;
                }
            }
            // the file says it is a dex and is not readable as one: a broken dex
            // (exit 4), not "not a dex"; the library's own error says why
            throw new DexIO.InvalidDexFile(
                    "flat " + atZero.name() + " magic found but no API interpretation reads it (tried " +
                            java.util.Arrays.toString(apiLadder(atZero, apiOverride, era)) + "); last error at "
                            + errors.get(errors.size() - 1));
        }
        // magic scan: packer-shuffled dex, cdex inside vdex, any wrapped form
        List<Integer> candidates = new ArrayList<>();
        for (int off = 0; off + 8 <= data.length; off++) {
            if (versionAt(data, off) != null) {
                candidates.add(off);
            }
        }
        List<String> found = new ArrayList<>();
        for (int off : candidates) {
            DexVersion v = versionAt(data, off);
            if (found.size() < 8) {
                found.add(v.name() + "@" + Integer.toHexString(off));
            }
            for (int api : apiLadder(v, apiOverride, era)) {
                for (int contentOffset : new int[]{0, off}) {
                    ReadResult rr = tryRead(data, v, off, contentOffset, api, era, deep, errors);
                    if (rr != null) {
                        return rr;
                    }
                }
            }
        }
        if (!found.isEmpty()) {
            String shown = String.join(", ", found.subList(0, Math.min(3, found.size())))
                    + (found.size() > 3 ? " +" + (found.size() - 3) + " more" : "");
            throw new DexIO.NotADexFile("dex magic found (" + shown + ") but no API interpretation "
                    + "reads it — a format variant beyond current DexFile support; see README limits"
                    + "; last error at " + errors.get(errors.size() - 1));
        }
        throw new DexIO.NotADexFile("no readable dex magic found (flat, container, or wrapped)");
    }

    private static DexVersion versionAt(byte[] data, int off) {
        // A2: an empty (0-byte) input indexes data[off] unguarded — an empty
        // file, or an empty .dex entry inside a zip, must read as "no magic"
        // so the callers report not_a_dex (exit 3), not ArrayIndexOutOfBounds.
        if (data == null || off < 0 || off + 8 > data.length) {
            return null;
        }
        // fast reject: every dex/cdex magic starts with 'd' or 'c'
        char first = (char) (data[off] & 0xFF);
        if (first != 'd' && first != 'c') {
            return null;
        }
        for (DexVersion v : DexVersion.values()) {
            byte[] magic = v.getMagicArray();
            if (off + magic.length <= data.length) {
                boolean eq = true;
                for (int i = 0; i < magic.length; i++) {
                    if (data[off + i] != magic[i]) {
                        eq = false;
                        break;
                    }
                }
                if (eq) {
                    return v;
                }
            }
        }
        return null;
    }


    private static Dex cacheToDex(DexIO.DexReaderCache cache) {
        // Dex.of() re-validates access flags and rejects real-world quirks (e.g. fields
        // carrying the 0x20 bit inside vdex-era cdex); Dex.raw() trusts the reader
        return Dex.raw(cache.getClasses());
    }

    /** Containers carry multiple parts — model-level surgery needs a single dex. */
    private static void requireSingleDex(ReadResult rr, String command) {
        if (rr.cache == null || rr.dex == null) {
            throw new UsageException(
                    "the input is a dex 041 container (" + rr.detected + ") — " + command
                    + " works on a single dex; run extract or convert first");
        }
    }

    private static WriteOptions writeOptions(DexVersion target) {
        return writeOptions(target, null);
    }

    record WriteOpts(WriteOptions opts, int api, boolean art) {
    }

    private static WriteOptions writeOptions(DexVersion target, Integer apiOverride) {
        return writeOptionsEx(target, apiOverride, null).opts();
    }

    /**
     * Write options with the era pinned: --era dalvik caps the effective api at
     * 20 (art=false), --era art floors it at 21 (art=true) — matching the read
     * ladder's family filter. Without --era the api/art follow the target
     * version (or the explicit --api override).
     */
    private static WriteOpts writeOptionsEx(DexVersion target, Integer apiOverride, String era) {
        int api = apiOverride != null ? apiOverride : target.getMinApi();
        boolean art;
        if (era != null) {
            art = era.equals("art");
            if (art && api < 21) {
                api = 21;       // --era art floors the api at 21
            }
            if (!art && api > 20) {
                api = 20;       // --era dalvik caps the api at 20
            }
        } else {
            art = api > 20;
        }
        // milestone targets have a narrow api window; --api/--era must land inside it
        if (target.isMilestone() && (api < target.getMinApi() || api > target.getMaxApi())) {
            throw new UsageException("cannot write " + target.name() + ": milestone targets require api "
                    + target.getMinApi() + ".." + target.getMaxApi() + " (got " + api + ")");
        }
        // found while probing the merge guard (C4): --era dalvik clamps the api
        // to 20, which cdex (minApi 28) and DEX041+ containers (minApi 35)
        // reject with a raw IllegalArgumentException — surface it as usage.
        // M4 finding: the message blamed --era dalvik even when the caller
        // pinned a low --api (e.g. convert --to 037 --api 21) — name the
        // actual cause.
        if (target.getMinApi() > api) {
            String cause;
            if (era != null && era.equals("dalvik")) {
                cause = "--era dalvik capped the api at " + api;
            } else if (apiOverride != null) {
                cause = "--api " + apiOverride + " is below the target's minimum";
            } else {
                cause = "the target requires api >= " + target.getMinApi();
            }
            throw new UsageException("cannot write " + target.name() + ": " + cause
                    + " (requires api >= " + target.getMinApi() + ")"
                    + (target.isDexContainer() ? " — drop --era, or convert to a flat version first" : ""));
        }
        // odex instructions are written verbatim: the runtime accepts them in any
        // dex version it supports (23 <= api <= 30 covers the quickened set).
        WriteOptions opts = WriteOptions.defaultOptions()
                .withDexVersion(target)
                .withTargetApi(api)
                .withTargetForArt(art)
                .withOdexInstructions(true)
                .withExpandedInstructions(api >= 14 && api <= 15)
                .withLambdaInstructions(api >= 24 && api <= 25);
        return new WriteOpts(opts, api, art);
    }

    private static byte[] readFile(String path) {
        try {
            return Files.readAllBytes(Path.of(path));
        } catch (IOException e) {
            throw new UsageException("cannot read '" + path + "': " + e.getMessage());
        }
    }

    private static void writeFile(String path, byte[] data) {
        try {
            Path p = Path.of(path);
            if (p.getParent() != null) {
                Files.createDirectories(p.getParent());
            }
            Files.write(p, data);
        } catch (IOException e) {
            throw new UsageException("cannot write '" + path + "': " + e.getMessage());
        }
    }

    /**
     * 009/013 models carry the era's *legacy* instruction set (the m-prefixed
     * opcodes — standard for their day, not odex); the library's LegacyRewriter
     * converts them to the modern set so a standard write works.
     */
    private static Dex toModernIfNeeded(DexVersion version, Dex dex) {
        if (!version.isMilestone()) {
            return dex;
        }
        return new LegacyRewriter().rewriteDex(dex);
    }

    // ── ambiguous odex opcode detection (CLI-side; no upstream changes) ───
    //
    // Within ONE option set a byte has exactly one claimant; ambiguity is
    // ACROSS option sets: the same byte decodes as different instructions
    // depending on the reader's api / art-vs-dalvik era, and the file carries
    // no runtime-era info, so our interpretation guess decides the meaning.
    // Example: 0xed is THROW_VERIFICATION_ERROR (dalvik, api >= 5) and
    // IPUT_CHAR_QUICK (api 23-30) — same size, unrelated semantics.

    private static final Map<DexVersion, Map<Integer, List<String>>> AMBIGUOUS_BYTES = new ConcurrentHashMap<>();
    private static final Map<DexVersion, Map<String, List<Integer>>> CLAIMANT_BYTES = new ConcurrentHashMap<>();

    private static void buildAmbiguity(DexVersion version) {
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

    /** True when this opcode's byte has other claimants under other option sets. */
    private static boolean isAmbiguous(Opcode op, DexVersion version) {
        buildAmbiguity(version);
        return CLAIMANT_BYTES.get(version).containsKey(op.name());
    }

    /** The opcodes that claim the same byte as this one, under other option sets. */
    private static List<String> alternativeClaimants(Opcode op, DexVersion version) {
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

    private static boolean readArtOf(int readApi, String era) {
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
    private static OdexScan scanModel(Dex dex, DexVersion version, int readApi, String era) {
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

    private static String hex(byte... values) {
        StringBuilder sb = new StringBuilder();
        for (int v : values) {
            sb.append(sb.isEmpty() ? "" : ", ").append(String.format("0x%02x", v));
        }
        return sb.toString();
    }

    private static OdexScan aggregateScans(List<OdexScan> scans, int readApi, boolean readArt) {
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
    private static void attachScan(Map<String, Object> entry, OdexScan scan, boolean overridden) {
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

    static final class AmbiguousOdexException extends RuntimeException {
        AmbiguousOdexException(String message) {
            super(message);
        }
    }

    private static String hexBytes(List<Integer> bytes) {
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
    private static boolean guardAmbiguousWrite(OdexScan scan, WriteOpts wo,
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

    private static String ambiguousNote(int readApi, boolean readArt, String ops, String bytes) {
        return ambiguousNote("api " + readApi + " (" + (readArt ? "art" : "dalvik") + ")", ops, bytes);
    }

    /** C4: interpretations variant — merges may read ambiguous inputs at several interpretations. */
    private static String ambiguousNote(String interpretation, String ops, String bytes) {
        return "era-ambiguous odex opcodes present (" + ops + " at byte" + (bytes.contains(",") ? "s" : "")
                + " " + bytes + "): the same bytes decode as different instructions under "
                + "dalvik- vs art-era interpretations; the ambiguous input(s) were read at "
                + interpretation + " — writing under a different api/era changes their meaning "
                + "silently; pin --era or pass --allow-ambiguous-odex";
    }

    private static final String ODEX_NOTE =
            "non-ambiguous odex opcodes are written verbatim — the on-device runtime "
                    + "accepts them; analysis tools may not resolve quickened references "
                    + "(DexFile's own smali printer handles odex/legacy/expanded opcodes)";

    /**
     * Write a full dex, mapping the remaining constraint failure to an honest
     * error: with odex instructions enabled and legacy instructions rewritten,
     * this only fires for genuinely incompatible target choices.
     */
    private static ReadResult writeDex(String path, WriteOptions opts, Dex dex, DexVersion version,
                                 List<String> ambiguousOps, List<Integer> ambiguousBytes) {
        return writeDex(path, opts, dex, version, ambiguousOps, ambiguousBytes, null);
    }

    private static ReadResult writeDex(String path, WriteOptions opts, Dex dex, DexVersion version,
                                 List<String> ambiguousOps, List<Integer> ambiguousBytes,
                                 String command) {
        byte[] out;
        try {
            out = DexIO.write(opts, dex);
        } catch (IllegalArgumentException e) {
            String msg = String.valueOf(e.getMessage());
            if (msg.contains("Constraints for opcode")) {
                String op = msg.substring(msg.indexOf("opcode ") + 7);
                op = op.substring(0, op.contains(" ") ? op.indexOf(' ') : op.length());
                // if the failing opcode is era-ambiguous, the model may have been
                // decoded under the wrong runtime era — say so explicitly
                String extra = "";
                if (ambiguousOps.contains(op)) {
                    extra = " This opcode's byte (" + hexBytes(new ArrayList<>(ambiguousBytes))
                            + ") is era-ambiguous — the model may have been decoded under the "
                            + "wrong runtime era; pin --era to the file's runtime.";
                }
                // A7: only convert carries --to — the hint must fit each command
                String hint = "convert".equals(command)
                        ? "try another --to (e.g. dalvik-era odex like invoke-direct-empty needs "
                          + "--to 035; the write target uses the version's own minimum api)."
                        : "pin --api/--era to match the file's runtime era.";
                throw new DexIO.InvalidDexFile("cannot write opcode " + op + " into the chosen "
                        + "target — era-specific instructions pin the targetApi range. " + hint + extra);
            }
            throw e;
        } catch (IllegalStateException e) {
            // N4: a write that exceeds a 64K section limit used to leak the
            // raw IllegalStateException (reproduced: assemble of a class with
            // 70k method refs printed 'Size(70003) should not exceed
            // limit(65534)' as kind=unexpected exit 1; merge already mapped
            // it to a usage error). Every command gets the same honest
            // usage error naming the section and the split path.
            String message = String.valueOf(e.getMessage());
            if (message.contains("should not exceed limit")) {
                throw new UsageException("the write exceeds a 64K section limit: " + message
                        + " — split the classes across dex files first"
                        + ("merge".equals(command) ? " and merge each shard separately" : ""));
            }
            throw e;
        }
        return writeVerifiedDex(path, out, command);
    }

    /**
     * Sweep item M: EVERY dex write path is validated before it replaces
     * anything. The bytes are written to a staging sibling, read back with
     * the deep reader, and only then moved onto the target path — a write
     * the reader refuses (or that cannot be staged) leaves the target with
     * its previous bytes and fails with a structured error instead of
     * exiting 0 with a corrupt dex.
     */
    private static ReadResult writeVerifiedDex(String path, byte[] out, String command) {
        Path dest = Path.of(path);
        Path staging = dest.resolveSibling(dest.getFileName() + ".dexfile-staging");
        writeFile(staging.toString(), out);
        byte[] written;
        try {
            written = readFile(staging.toString());
        } catch (RuntimeException e) {
            try {
                Files.deleteIfExists(staging);
            } catch (IOException ignored) {
                // the error below is the important part
            }
            throw new UsageException("the " + (command != null ? command : "write")
                    + " output could not be re-read for verification: " + e.getMessage());
        }
        ReadResult readBack;
        try {
            readBack = readAny(written, null, null, true);
        } catch (RuntimeException e) {
            try {
                Files.deleteIfExists(staging);
            } catch (IOException ignored) {
                // as above
            }
            String what = command != null ? command : "write";
            if (e instanceof DexIO.NotADexFile) {
                throw new DexIO.NotADexFile("the " + what + " output does not read back ("
                        + e.getMessage() + ") — no output was written to '" + dest + "'");
            }
            if (e instanceof DexIO.InvalidDexFile) {
                throw new DexIO.InvalidDexFile("the " + what + " output does not read back ("
                        + e.getMessage() + ") — no output was written to '" + dest + "'");
            }
            throw new UsageException("the " + what + " output does not read back ("
                    + e.getMessage() + ") — no output was written to '" + dest + "'");
        }
        try {
            try {
                Files.move(staging, dest, StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(staging, dest, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            try {
                Files.deleteIfExists(staging);
            } catch (IOException ignored) {
                // fall through to the usage error
            }
            throw new UsageException("could not move the verified output into place: "
                    + e.getMessage());
        }
        return readBack;
    }

    /** {@code Lcom/x/Foo;} as smali prints it, or {@code com.x.Foo}: both name the class. */
    static String dottedName(String name) {
        return name.length() > 2 && name.startsWith("L") && name.endsWith(";")
                ? name.substring(1, name.length() - 1).replace('/', '.') : name;
    }

    private static boolean isZip(byte[] data) {
        return data.length > 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 3 && data[3] == 4;
    }

    private static String defaultOut(String input, String suffix) {
        String stem = input;
        for (String ext : new String[]{".apk", ".dex", ".vdex", ".cdex", ".jar", ".smali"}) {
            if (stem.toLowerCase(Locale.ROOT).endsWith(ext)) {
                stem = stem.substring(0, stem.length() - ext.length());
                break;
            }
        }
        return stem + suffix;
    }

    // ── info ──────────────────────────────────────────────────────────────

    static Map<String, Object> info(String file, Integer apiOverride, boolean listClasses, int limit,
                                    String era, boolean scan) {
        byte[] data = readFile(file);
        DexVersion atZero = versionAt(data, 0);
        if (atZero != null && atZero.isDexContainer()) {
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
            attachScan(out, scanModel(rr.dex, rr.version, rr.api, era), false);
        }
        if (listClasses) {
            List<String> names = new ArrayList<>();
            for (ClassDef cls : rr.cache.getClasses()) {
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

    private static Map<String, Object> dexInfo(ReadResult rr) {
        Map<String, Object> counts = Json.obj(
                "classes", rr.cache.getClasses().size(),
                "methods", rr.cache.getMethods().size(),
                "fields", rr.cache.getFields().size(),
                "strings", rr.cache.getStrings().size(),
                "types", rr.cache.getTypes().size(),
                "map_items", rr.cache.getMapItems().size(),
                "method_handles", rr.cache.getMethodHandles().size(),
                "call_sites", rr.cache.getCallSites().size());
        Map<String, Object> out = Json.obj(
                "version", rr.version.name(),
                "target_api", rr.api,
                "compact", rr.version.isCompact(),
                "container", rr.version.isDexContainer(),
                "detected", rr.detected,
                "counts", counts);
        return out;
    }

    private static Map<String, Object> dexInfo(Dex dex, DexVersion version, String detected, String label) {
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

    // ── extract ───────────────────────────────────────────────────────────

    /**
     * Default per-entry cap for extract, matching the wrapper's
     * DEFAULT_ENTRY_CAP_MB; overridable with --max-entry-mb (0 disables).
     */
    static final int DEFAULT_MAX_ENTRY_MB = 256;

    /**
     * Extract: zip inputs are opened directly (the whole file is never held in
     * memory), entries are streamed to disk under a per-entry cap, and entry
     * names are validated against the output directory (zip-slip refusal).
     * Nested entry names (assets/x.dex) are kept as subdirectories inside the
     * output dir; anything resolving outside it (absolute, "..", backslash,
     * NUL) is skipped and reported in an additive "skipped" key with the
     * reason ("escapes_out_dir" / "bad_name" / "too_large" / "unreadable_entry"
     * / "not_a_dex"). A bare .dex input is checked against the cap before it is
     * read (a hard error), and one that is not dex content fails not_a_dex.
     */
    static Map<String, Object> extract(String input, String outDir, Integer apiOverride, String era,
                                       Integer maxEntryMb) {
        int capMb = maxEntryMb != null ? maxEntryMb : DEFAULT_MAX_ENTRY_MB;
        long capBytes = capMb <= 0 ? Long.MAX_VALUE : capMb * 1024L * 1024L;
        String dir = outDir != null ? outDir : defaultOut(input, "_dex_extract");
        Path out = Path.of(dir).toAbsolutePath().normalize();
        List<Object> dexes = new ArrayList<>();
        List<Object> skipped = new ArrayList<>();
        List<Object> duplicateEntries = new ArrayList<>();
        java.util.Set<String> usedEntryNames = new java.util.HashSet<>();

        // sniff: only the first 4 bytes decide zip vs dex (the whole file is
        // never preloaded — R8/C7)
        try (InputStream sniff = Files.newInputStream(Path.of(input))) {
            byte[] magic = new byte[4];
            int n = sniff.readNBytes(magic, 0, 4);
            if (n == 4 && magic[0] == 'P' && magic[1] == 'K' && magic[2] == 3 && magic[3] == 4) {
                try (ZipFile zip = new ZipFile(Path.of(input).toFile())) {
                    Enumeration<? extends ZipEntry> entries = zip.entries();
                    while (entries.hasMoreElements()) {
                        ZipEntry entry = entries.nextElement();
                        if (entry.isDirectory() || !entry.getName().endsWith(".dex")) {
                            continue;
                        }
                        String reason = checkEntryName(entry.getName(), out);
                        if (reason != null) {
                            skipped.add(Json.obj("name", entry.getName(), "reason", reason));
                            continue;
                        }
                        // Two same-named entries are legal in a zip and hostile
                        // APKs use them: write each to a unique name instead of
                        // silently letting the second overwrite the first.
                        // (F-22: the .dupN name is reserved here, but the
                        // duplicate_entry report is only recorded once the size
                        // checks pass — a skipped-too-large duplicate is not
                        // "written as" anything.)
                        String reportName = entry.getName();
                        // Reserve the name by the path it lands on, not its
                        // spelling: "sub/../classes.dex" and "./classes.dex"
                        // write onto classes.dex too.
                        String landsOn = out.relativize(out.resolve(entry.getName()).normalize())
                                .toString();
                        String extractName = reserveName(landsOn, usedEntryNames);
                        boolean renamed = !extractName.equals(landsOn);
                        long declared = entry.getSize();
                        if (capMb > 0 && declared > capBytes) {
                            skipped.add(Json.obj("name", entry.getName(), "reason", "too_large"));
                            continue;
                        }
                        Path target = out.resolve(extractName).normalize();
                        Files.createDirectories(target.getParent());
                        byte[] dexBytes;
                        try (InputStream in = zip.getInputStream(entry)) {
                            dexBytes = readBounded(in, capBytes, entry.getName());
                        } catch (TooLargeException e) {
                            // declared size lied — the streamed read caught it
                            skipped.add(Json.obj("name", entry.getName(), "reason", "too_large"));
                            continue;
                        } catch (IOException e) {
                            // a corrupt entry must not abort the whole extract —
                            // report it and keep going (F-20)
                            skipped.add(Json.obj("name", entry.getName(),
                                    "reason", "unreadable_entry",
                                    "error", String.valueOf(e.getMessage())));
                            continue;
                        }
                        List<Object> written;
                        try {
                            written = extractDexBlob(dexBytes, extractName, out.toString(),
                                    apiOverride, era, usedEntryNames);
                        } catch (UnreadableDexException e) {
                            // a corrupt container entry is skipped like a corrupt
                            // flat one; it must not abort the whole extract
                            skipped.add(Json.obj("name", entry.getName(), "reason", "invalid_dex",
                                    "error", String.valueOf(e.getCause().getMessage())));
                            continue;
                        }
                        if (!renamed) {
                            if (written.isEmpty()) {
                                // F-20: the entry is not dex content — it is
                                // reported as skipped, never written
                                skipped.add(Json.obj("name", entry.getName(),
                                        "reason", "not_a_dex"));
                            } else {
                                dexes.addAll(written);
                            }
                        } else {
                            if (!written.isEmpty()) {
                                // the copy really landed under its .dupN name
                                duplicateEntries.add(Json.obj("entry", reportName,
                                        "written_as", extractName));
                                dexes.addAll(written);
                            } else {
                                // an unreadable duplicate writes nothing and is
                                // not reported as written
                                skipped.add(Json.obj("name", entry.getName(),
                                        "reason", "not_a_dex"));
                            }
                        }
                    }
                } catch (IOException e) {
                    throw new UsageException("cannot read zip '" + input + "': " + e.getMessage());
                }
            } else {
                // F-22: check the file size BEFORE reading it — a bare .dex
                // above the cap used to be read fully, then refused
                Path inPath = Path.of(input);
                long fileBytes;
                try {
                    fileBytes = Files.size(inPath);
                } catch (IOException e) {
                    throw new UsageException("cannot read '" + input + "': " + e.getMessage());
                }
                if (capMb > 0 && fileBytes > capBytes) {
                    throw new UsageException("input is " + fileBytes / (1024 * 1024)
                            + " MB, above the " + capMb + " MB entry cap (raise --max-entry-mb, or set it to 0)");
                }
                byte[] data = readFile(input);
                List<Object> written;
                try {
                    written = extractDexBlob(data, inPath.getFileName().toString(),
                            out.toString(), apiOverride, era, new java.util.HashSet<>());
                } catch (UnreadableDexException e) {
                    throw (RuntimeException) e.getCause();
                }
                if (written.isEmpty()) {
                    // F-20: a bare input that is not dex content (garbage,
                    // empty, truncated) fails with the structured not_a_dex
                    // error and writes nothing
                    throw new DexIO.NotADexFile("'" + input + "' is not a dex (no readable "
                            + "dex magic found — flat, container, or wrapped)");
                }
                dexes.addAll(written);
            }
        } catch (IOException e) {
            throw new UsageException("cannot read '" + input + "': " + e.getMessage());
        }
        if (dexes.isEmpty() && skipped.isEmpty()) {
            throw new DexIO.NotADexFile("no .dex entries inside '" + input + "'");
        }
        if (dexes.isEmpty()) {
            throw new DexIO.NotADexFile("no usable .dex entries inside '" + input
                    + "' (" + skipped.size() + " skipped)");
        }
        Map<String, Object> result = Json.obj("input", input, "out_dir", dir,
                "dex_files", dexes, "dex_count", dexes.size());
        if (!skipped.isEmpty()) {
            result.put("skipped", skipped);
        }
        if (!duplicateEntries.isEmpty()) {
            result.put("duplicate_entry", Json.obj(
                    "severity", "warning",
                    "message", "the archive carries entry names that land on the same file "
                            + "(duplicates, aliases like sub/../x.dex, or a container part's name); "
                            + "each copy was written under its own .dupN name so nothing was overwritten",
                    "entries", duplicateEntries));
        }
        return result;
    }

    /** A streamed read hit the cap (the declared zip size can lie). */
    private static final class TooLargeException extends IOException {
        TooLargeException(String message) {
            super(message);
        }
    }

    /** Reads at most capBytes (detected while streaming; the header can lie). */
    private static byte[] readBounded(InputStream in, long capBytes, String label) throws IOException {
        java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
        byte[] chunk = new byte[1024 * 1024];
        long total = 0;
        int n;
        while ((n = in.read(chunk)) > 0) {
            total += n;
            if (total > capBytes) {
                throw new TooLargeException(label + " exceeds the entry cap while streaming");
            }
            buf.write(chunk, 0, n);
        }
        return buf.toByteArray();
    }

    /**
     * A1: resolve the entry name against the (normalized, absolute) output
     * directory; refuse anything not strictly inside it. Returns an error
     * reason, or null when the name is acceptable.
     */
    private static String checkEntryName(String entryName, Path outDir) {
        if (entryName.contains("\\") || entryName.contains("\u0000")) {
            return "bad_name";
        }
        Path p = Path.of(entryName);
        if (p.isAbsolute()) {
            return "escapes_out_dir";
        }
        Path resolved = outDir.resolve(entryName).normalize();
        if (!resolved.startsWith(outDir) || resolved.equals(outDir)) {
            return "escapes_out_dir";
        }
        return null;
    }

    /** A dex or container blob that does not read; the cause is the library's error. */
    private static final class UnreadableDexException extends RuntimeException {
        UnreadableDexException(RuntimeException cause) {
            super(cause);
        }
    }

    /** The first of name, name.dup1.dex, name.dup2.dex, … that is not reserved yet; reserves it. */
    private static String reserveName(String name, java.util.Set<String> reserved) {
        if (reserved.add(name)) {
            return name;
        }
        String base = name.endsWith(".dex") ? name.substring(0, name.length() - 4) : name;
        int dup = 1;
        while (!reserved.add(base + ".dup" + dup + ".dex")) {
            dup++;
        }
        return base + ".dup" + dup + ".dex";
    }

    private static List<Object> extractDexBlob(byte[] data, String label, String dir, Integer apiOverride, String era,
                                               java.util.Set<String> reserved) {
        List<Object> out = new ArrayList<>();
        DexVersion v = versionAt(data, 0);
        if (v != null && v.isDexContainer()) {
            int readApi = apiOverride != null ? apiOverride : v.getMinApi();
            boolean readArt = readArtOf(readApi, era);
            Dex[] parts;
            List<OdexScan> scans = new ArrayList<>();
            try {
                parts = DexIO.readDexContainer(readOptions(v, apiOverride, era), data, 0);
                for (Dex part : parts) {
                    scans.add(scanModel(part, v, readApi, era));
                }
            } catch (RuntimeException e) {
                throw new UnreadableDexException(e);
            }
            WriteOpts wo = writeOptionsEx(DexVersion.DEX035, apiOverride, era);
            boolean overridden = guardAmbiguousWrite(
                    aggregateScans(scans, readApi, readArt), wo, false, "extract");
            for (int i = 0; i < parts.length; i++) {
                // F-D2: part names share the reserved set with entry names, so a
                // part and an entry of the same name never overwrite each other
                String wanted = label + ".part" + i + ".dex";
                String name = reserveName(wanted, reserved);
                String path = Path.of(dir, name).toString();
                Map<String, Object> partInfo = Json.obj("name", name, "path", path, "from", v.name(),
                        "classes", parts[i].getClasses().size(), "container_part", true);
                if (!name.equals(wanted)) {
                    partInfo.put("renamed_from", wanted);
                }
                writeDex(path, wo.opts(), parts[i], v, scans.get(i).ambiguousOps(),
                        scans.get(i).ambiguousBytes());
                if (overridden) {
                    partInfo.put("warning", ambiguousNote(readApi, readArt,
                            String.join(", ", scans.get(i).ambiguousOps()),
                            hexBytes(scans.get(i).ambiguousBytes())));
                }
                out.add(partInfo);
            }
            return out;
        }
        String name = label.endsWith(".dex") ? label : label + ".dex";
        String path = Path.of(dir, name).toString();
        // F-20: the blob is written only when it IS dex content. A garbage
        // blob used to be copied as <name>.dex with rc 0 and
        // info.version "unreadable" — scripts that trust the exit code
        // treated garbage as extracted dex. An unreadable blob writes
        // nothing; the caller decides how to report it (the bare input
        // path fails not_a_dex, a zip entry is skipped with that reason).
        Map<String, Object> info;
        try {
            // shallow read: extract only needs the section counts for its report
            ReadResult rr = readAny(data, apiOverride, era, false);
            info = Json.obj("version", rr.version.name(), "classes", rr.cache.getClasses().size());
        } catch (DexIO.InvalidDexFile e) {
            // a dex magic at offset 0 that does not read: broken, not "not a dex"
            throw new UnreadableDexException(e);
        } catch (RuntimeException e) {
            // not dex content: not written, nothing added to out
            return out;
        }
        // F-45: the write is OUTSIDE the catch above. It shared that catch in
        // 0.5.0, so a write that failed (the target is a directory, the folder
        // is read-only, the disk is full) was reported as "not a dex" — kind
        // not_a_dex, rc 3 — instead of the usage error 0.4.0 gave.
        writeFile(path, data);
        out.add(Json.obj("name", name, "path", path, "info", info));
        return out;
    }

    // ── convert ──

    /** The versions `convert --to` advertises. The dev writer supports the four
     * milestones as same-version round-trips; the modern versions and cdex are
     * cross-version targets. */
    private static final Set<DexVersion> CONVERT_TARGETS = Set.of(
            DexVersion.DEX007, DexVersion.DEX009, DexVersion.DEX012, DexVersion.DEX013,
            DexVersion.DEX035, DexVersion.DEX036, DexVersion.DEX037, DexVersion.DEX038,
            DexVersion.DEX039, DexVersion.DEX040, DexVersion.DEX041, DexVersion.CDEX001);

    static DexVersion parseVersion(String s) {
        String normalized = s.toUpperCase(Locale.ROOT).replace("-", "");
        DexVersion v = tryVersion(normalized);
        if (v == null && !normalized.startsWith("DEX")) {
            v = tryVersion("DEX" + normalized);
        }
        if (v != null && !CONVERT_TARGETS.contains(v)) {
            // a real enum value outside the advertised set: the message
            // lists what convert can actually write
            v = null;
        }
        if (v == null) {
            throw new UsageException("unknown or unsupported --to version '" + s
                    + "' (supported: 007, 009, 012, 013, 035, 036, 037, 038, 039, 040, 041, cdex001)");
        }
        return v;
    }

    private static DexVersion tryVersion(String name) {
        try {
            return DexVersion.valueOf(name);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    static Map<String, Object> convert(String input, String toVersion, String outPath, Integer apiOverride, String era,
                                       boolean allowAmbiguous) {
        byte[] data = readFile(input);
        DexVersion target = parseVersion(toVersion);
        List<Object> converted = new ArrayList<>();
        DexVersion atZero = versionAt(data, 0);
        if (atZero != null && atZero.isDexContainer()) {
            if (target.isMilestone()) {
                throw new UsageException("milestone target " + target.name()
                        + " cannot be written from a dex container — extract or convert to a flat version first");
            }
            WriteOpts wo = writeOptionsEx(target, apiOverride, era);
            Dex[] parts = DexIO.readDexContainer(readOptions(atZero, apiOverride, era), data, 0);
            int readApi = apiOverride != null ? apiOverride : atZero.getMinApi();
            List<OdexScan> scans = new ArrayList<>();
            for (Dex part : parts) {
                scans.add(scanModel(part, atZero, readApi, era));
            }
            boolean overridden = guardAmbiguousWrite(
                    aggregateScans(scans, readApi, readArtOf(readApi, era)), wo, allowAmbiguous, "convert");
            for (int i = 0; i < parts.length; i++) {
                String path = (outPath != null && parts.length == 1)
                        ? outPath
                        : (outPath != null ? stripDex(outPath) + ".part" + i + ".dex" : defaultOut(input, ".part" + i + "." + shortVer(target) + ".dex"));
                // A6 (convert-container): route the part write through writeDex
                // so a write-constraint failure is the honest invalid_dex
                // (exit 4) instead of a raw IllegalArgumentException — the
                // same mapping assemble/extract use. Options were already
                // honored here; the mapping was the missing half.
                writeDex(path, wo.opts(), parts[i], atZero,
                        scans.get(i).ambiguousOps(), scans.get(i).ambiguousBytes(), "convert");
                Map<String, Object> entry = Json.obj("path", path, "from", atZero.name(), "to", target.name(),
                        "classes", parts[i].getClasses().size());
                attachScan(entry, scans.get(i), overridden);
                converted.add(entry);
            }
        } else {
            ReadResult rr = readAny(data, apiOverride, era, true);
            Dex outDex;
            WriteOpts wo;
            if (target.isMilestone()) {
                if (rr.version != target) {
                    throw new UsageException("milestone target " + target.name()
                            + " supports only a same-version round-trip (input is " + rr.version.name()
                            + "); convert to 035+ for a cross-version rewrite");
                }
                outDex = rr.dex; // no LegacyRewriter: the target is the input's own format
                wo = writeOptionsEx(target, apiOverride != null ? apiOverride : rr.api, era);
            } else {
                outDex = toModernIfNeeded(rr.version, rr.dex);
                wo = writeOptionsEx(target, apiOverride, era);
            }
            String path = outPath != null ? outPath : defaultOut(input, "." + shortVer(target) + ".dex");
            OdexScan scan = scanModel(rr.dex, rr.version, rr.api, era);
            boolean overridden = guardAmbiguousWrite(scan, wo, allowAmbiguous, "convert");
            writeDex(path, wo.opts(), outDex, rr.version,
                    scan.ambiguousOps(), scan.ambiguousBytes(), "convert");
            Map<String, Object> entry = Json.obj("path", path, "from", rr.version.name(), "to", target.name(),
                    "classes", rr.cache.getClasses().size(), "detected", rr.detected);
            attachScan(entry, scan, overridden);
            converted.add(entry);
        }
        return Json.obj("input", input, "target_version", target.name(), "converted", converted);
    }

    private static String shortVer(DexVersion v) {
        return v.name().replace("DEX", "").toLowerCase(Locale.ROOT);
    }

    private static String stripDex(String path) {
        return path.toLowerCase(Locale.ROOT).endsWith(".dex")
                ? path.substring(0, path.length() - 4) : path;
    }

    // ── assemble ──────────────────────────────────────────────────────────

    static Map<String, Object> assemble(String smaliPath, String outPath, Integer apiOverride,
                                        String era) {
        String smali;
        try {
            smali = Files.readString(Path.of(smaliPath), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UsageException("cannot read '" + smaliPath + "': " + e.getMessage());
        }
        return assembleText(smali, outPath, smaliPath, apiOverride, era);
    }

    static Map<String, Object> assembleText(String smali, String outPath, String label, Integer apiOverride,
                                            String era) {
        ClassDef cls;
        try {
            cls = SmaliIO.parseClass(smali);
        } catch (RuntimeException e) {
            throw new UsageException("smali parse failed for '" + label + "': " + e.getMessage());
        }
        DexVersion target = parseVersion("035");
        if (apiOverride != null) {
            target = DexVersion.forApi(apiOverride);
        }
        String path = outPath != null ? outPath : defaultOut(label, ".dex");
        // A6 + N4: assemble routes through writeDex like every other writer —
        // the constraint failure maps to an honest invalid_dex (exit 4) with
        // the era hint, and a 64K-limit failure maps to a usage error
        // (reproduced at 0.3.0: 'assemble Ide.smali --api 26' leaked the raw
        // 'Constraints for opcode INVOKE_DIRECT_EMPTY' as kind=unexpected).
        WriteOpts wo = writeOptionsEx(target, apiOverride, era);
        writeDex(path, wo.opts(), Dex.of(cls), target, List.of(), List.of(), "assemble");
        return Json.obj(
                "out", path,
                "class", cls.getType().getName(),
                "methods", cls.getMethods().size(),
                "fields", cls.getFields().size(),
                "version", target.name());
    }

    // ── outline ───────────────────────────────────────────────────────────

    static Map<String, Object> outline(String input, String classArg, Integer apiOverride, String era) {
        String className = dottedName(classArg);
        byte[] data = readFile(input);
        ReadResult rr = readAny(data, apiOverride, era, true);
        requireSingleDex(rr, "outline");
        for (ClassDef cls : rr.cache.getClasses()) {
            if (cls.getType().getName().equals(className)) {
                List<Object> fields = new ArrayList<>();
                for (FieldDef f : cls.getFields()) {
                    fields.add(Json.obj("name", f.getName(),
                            "type", f.getType().getDescriptor(),
                            "flags", com.v7878.dex.AccessFlag.formatAccessFlagsForField(f.getAccessFlags())));
                }
                List<Object> methods = new ArrayList<>();
                for (MethodDef m : cls.getMethods()) {
                    Integer registers = m.getImplementation() != null
                            ? m.getImplementation().getRegisterCount() : null;
                    methods.add(Json.obj("name", m.getName(),
                            "descriptor", m.getProto().getDescriptor(),
                            "flags", com.v7878.dex.AccessFlag.formatAccessFlagsForMethod(m.getAccessFlags()),
                            "registers", registers));
                }
                List<Object> interfaces = new ArrayList<>();
                for (TypeId it : cls.getInterfaces()) {
                    interfaces.add(it.getName());
                }
                return Json.obj(
                        "class", cls.getType().getName(),
                        "descriptor", cls.getType().getDescriptor(),
                        "super", cls.getSuperclass() != null ? cls.getSuperclass().getName() : null,
                        "interfaces", interfaces,
                        "access_flags", com.v7878.dex.AccessFlag.formatAccessFlagsForClass(cls.getAccessFlags()),
                        "fields", fields,
                        "field_count", fields.size(),
                        "methods", methods,
                        "method_count", methods.size(),
                        "annotations_count", cls.getAnnotations().size(),
                        "dex_version", rr.version.name());
            }
        }
        throw new UsageException("class '" + className + "' not found in '" + input + "'");
    }

    // ── split ─────────────────────────────────────────────────────────────

    static Map<String, Object> split(String input, String outDir, Integer apiOverride, String era,
                                     boolean allowAmbiguous) {
        byte[] data = readFile(input);
        ReadResult rr = readAny(data, apiOverride, era, true);
        requireSingleDex(rr, "split");
        String dir = outDir != null ? outDir : defaultOut(input, "_split");
        WriteOpts wo = writeOptionsEx(parseVersion("035"), apiOverride, era);
        OdexScan scan = scanModel(rr.dex, rr.version, rr.api, era);
        boolean overridden = guardAmbiguousWrite(scan, wo, allowAmbiguous, "split");
        List<Dex> parts = DexIO.balanceAll(wo.opts(),
                toModernIfNeeded(rr.version, rr.dex).getClasses());
        String stem = Path.of(input).getFileName().toString();
        if (stem.endsWith(".dex")) {
            stem = stem.substring(0, stem.length() - 4);
        }
        List<Object> written = new ArrayList<>();
        for (int i = 0; i < parts.size(); i++) {
            String path = Path.of(dir, stem + ".part" + i + ".dex").toString();
            writeDex(path, wo.opts(), parts.get(i), rr.version,
                    scan.ambiguousOps(), scan.ambiguousBytes(), "split");
            written.add(Json.obj("path", path, "classes", parts.get(i).getClasses().size()));
        }
        Map<String, Object> out = Json.obj("input", input, "out_dir", dir, "total_classes", rr.cache.getClasses().size(),
                "parts", written, "part_count", parts.size(),
                "note", "DexBalancer decides the shard count (64K-reference limit)");
        attachScan(out, scan, overridden);
        return out;
    }

    // ── validate ──────────────────────────────────────────────────────────

    static Map<String, Object> validate(String input, Integer apiOverride, Integer maxIssues, String era) {
        byte[] data = readFile(input);
        ReadResult rr = readAny(data, apiOverride, era, true);
        requireSingleDex(rr, "validate");
        Dex dex = toModernIfNeeded(rr.version, rr.dex);

        // self-contained classpath: only this dex's own classes are known.
        // A hierarchy that leaves the dex makes resolution non-determinable
        // (Result.exact() == false) — those references are counted as
        // unknown, never reported as broken.
        Map<TypeId, ClassDef> byType = new LinkedHashMap<>();
        for (ClassDef cls : dex.getClasses()) {
            byType.putIfAbsent(cls.getType(), cls);
        }
        com.v7878.dex.analysis.ClassPath cp =
                new com.v7878.dex.analysis.ClassPath(byType::get);

        List<Object> issues = new ArrayList<>();
        int cap = maxIssues != null ? maxIssues : 200;
        if (cap <= 0) {
            throw new UsageException("--max-issues must be positive");
        }
        int issueTotal = 0;
        int classesChecked = 0;
        int methodsAnalyzed = 0;
        int duplicates = 0;

        Set<TypeId> seenTypes = new java.util.HashSet<>();
        for (ClassDef cls : dex.getClasses()) {
            if (seenTypes.add(cls.getType())) {
                continue;
            }
            duplicates++;
            issueTotal++;
            if (issues.size() < cap) {
                issues.add(Json.obj("severity", "error", "kind", "duplicate_class",
                        "class", cls.getType().getName(),
                        "message", "class defined more than once"));
            }
        }

        for (ClassDef cls : dex.getClasses()) {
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
        for (com.v7878.dex.immutable.MethodId mid : rr.cache.getMethods()) {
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
        for (com.v7878.dex.immutable.FieldId fid : rr.cache.getFields()) {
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
                "version", rr.version.name(),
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
                "note", "self-contained classpath: references whose hierarchy leaves this dex "
                        + "(framework classes) are counted as unknown, not flagged; "
                        + "diagnostics from DexFile's ClassPath/analysis package — the "
                        + "dex-level analog of smali_diagnostics");
        if (notFoundTotal > 0) {
            out.put("missing_in_known_class_sample", notFound);
            out.put("missing_in_known_class_note", "the class is in this file and does not have the member; it is "
                    + "either inherited from a class outside the file or a broken reference");
        }
        attachScan(out, scanModel(rr.dex, rr.version, rr.api, era), false);
        return out;
    }

    // ── merge ─────────────────────────────────────────────────────────────

    static Map<String, Object> merge(List<String> inputs, String outPath,
                                     Integer apiOverride, String era, boolean allowAmbiguous,
                                     boolean allowCdex) {
        if (inputs.size() < 2) {
            throw new UsageException("merge needs at least two dex files");
        }
        DexVersion target;
        if (allowCdex) {
            target = DexVersion.CDEX001;
            if (apiOverride != null && (apiOverride < target.getMinApi()
                    || apiOverride > target.getMaxApi())) {
                throw new UsageException("cdex output requires --api "
                        + target.getMinApi() + ".." + target.getMaxApi()
                        + " (got " + apiOverride + ")");
            }
        } else {
            target = DexVersion.forApi(apiOverride != null ? apiOverride : 21);
        }
        WriteOpts wo = writeOptionsEx(target, apiOverride, era);

        List<ClassDef> classes = new ArrayList<>();
        Map<TypeId, String> owner = new LinkedHashMap<>();
        List<Object> perInput = new ArrayList<>();
        Set<String> versions = new java.util.TreeSet<>();
        List<OdexScan> scans = new ArrayList<>();
        for (String input : inputs) {
            byte[] data = readFile(input);
            ReadResult rr = readAny(data, apiOverride, era, true);
            requireSingleDex(rr, "merge");
            versions.add(rr.version.name());
            int added = 0;
            for (ClassDef cls : toModernIfNeeded(rr.version, rr.dex).getClasses()) {
                String prev = owner.putIfAbsent(cls.getType(), input);
                if (prev != null) {
                    throw new UsageException("duplicate class '" + cls.getType().getName()
                            + "' in '" + input + "' and '" + prev + "' — remove it from one of them first");
                }
                classes.add(cls);
                added++;
            }
            scans.add(scanModel(rr.dex, rr.version, rr.api, era));
            perInput.add(Json.obj("file", input, "version", rr.version.name(),
                    "classes", added));
            // per-input scan keys ride inside each per_input entry
            Map<String, Object> last = (Map<String, Object>) perInput.get(perInput.size() - 1);
            attachScan(last, scans.get(scans.size() - 1), false);
        }
        // C4: the guard must judge each input's ambiguous bytes against the
        // interpretation THEY were read under — the old aggregate used
        // scans.get(0).readApi()/readArt(), so a merge was refused or allowed
        // depending on INPUT ORDER (reproduced: merge --allow-cdex plain.dex
        // odexd.dex rc=5, but odexd.dex plain.dex rc=0; the ambiguous input
        // was read at exactly the write interpretation in the second case).
        boolean overridden = false;
        for (OdexScan scan : scans) {
            if (guardAmbiguousWrite(scan, wo, allowAmbiguous, "merge")) {
                overridden = true;
            }
        }
        OdexScan agg = aggregateScans(scans, scans.isEmpty() ? 0 : scans.get(0).readApi(),
                scans.isEmpty() ? false : scans.get(0).readArt());

        String path = outPath != null ? outPath : defaultOut(inputs.get(0), ".merged.dex");
        // N4: writeDex itself maps a 64K-limit write failure to the usage
        // error below (with the "merge each shard" tail via the command tag)
        writeDex(path, wo.opts(), Dex.of(classes), target,
                agg.ambiguousOps(), agg.ambiguousBytes(), "merge");
        boolean cdexOut = target.isCompact();
        boolean containerOut = target.isDexContainer();
        Map<String, Object> out = Json.obj(
                "inputs", inputs,
                "out", path,
                "target_version", target.name(),
                "classes", classes.size(),
                "per_input", perInput,
                "source_versions", versions,
                "cdex_written", cdexOut,
                "container_written", containerOut,
                "odex_instructions", agg.odexInstructions(),
                "note", cdexOut
                        ? "cdex output is a standalone/analysis artifact — not PathClassLoader-loadable on-device"
                        : containerOut
                        ? "merged into a single-component DEX041 container; each component still observes the 64K section limits"
                        : "merged into a single dex; if a section exceeds 64K the write fails with the limit named — split first");
        if (agg.ambiguousOdexInstructions() > 0) {
            out.put("ambiguous_odex_instructions", agg.ambiguousOdexInstructions());
            out.put("ambiguous_bytes", agg.ambiguousBytes().stream()
                    .map(b -> String.format("0x%02x", b)).toList());
            if (overridden) {
                // C4: the note must name the interpretation the ambiguous
                // inputs were read under — not input 0's
                List<String> interps = scans.stream()
                        .filter(s -> s.ambiguousOdexInstructions() > 0)
                        .map(s -> "api " + s.readApi() + ", " + (s.readArt() ? "art" : "dalvik"))
                        .distinct()
                        .toList();
                out.put("warning", ambiguousNote(String.join(" and ", interps),
                        String.join(", ", agg.ambiguousOps()), hexBytes(agg.ambiguousBytes())));
            }
        }
        return out;
    }

    // ── patch ─────────────────────────────────────────────────────────────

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
        Dex source = toModernIfNeeded(rr.version, rr.dex);
        OpRewriter rewriter = new OpRewriter(ops, source.getClasses());
        Dex patched = rewriter.rewriteDex(source);

        DexVersion original = rr.version;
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
        OdexScan scan = scanModel(rr.dex, rr.version, rr.api, era);
        boolean overridden = guardAmbiguousWrite(scan, wo, allowAmbiguous, "patch");
        // F-15: writeDex verifies its own output (writes to a staging
        // sibling, reads it back with the deep reader, and only then moves
        // it onto the target) — a patch whose model is invalid (e.g. a
        // method left NATIVE/ABSTRACT while carrying code) fails with a
        // structured error and leaves the target untouched.
        Set<String> brokenBefore = References.notFound(rr.cache.getClasses(), rr.cache);
        ReadResult written = writeDex(path, wo.opts(), patched, rr.version,
                scan.ambiguousOps(), scan.ambiguousBytes(), "patch");
        Set<String> brokenAfter = References.notFound(written.cache.getClasses(), written.cache);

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
    private static void normalizeClassNames(Map<String, Object> op) {
        op.computeIfPresent("class", (k, v) -> dottedName(String.valueOf(v)));
        op.computeIfPresent("to_class", (k, v) -> dottedName(String.valueOf(v)));
        if ("class".equals(op.get("target"))) {
            op.computeIfPresent("new_name", (k, v) -> dottedName(String.valueOf(v)));
        }
    }

    private static void requireOp(Map<String, Object> op) {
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
    private static void requireOpFields(Map<String, Object> op, String type) {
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
    private static void reqString(Map<String, Object> op, String key, String type) {
        if (!op.containsKey(key)) {
            throw new UsageException(type + " needs '" + key + "'");
        }
        if (!(op.get(key) instanceof String)) {
            throw new UsageException(type + " field '" + key + "' must be a string, got "
                    + show(op.get(key)));
        }
    }

    /** flip-flags set/clear must be lists of strings when present. */
    private static void reqFlagList(Map<String, Object> op, String key, String type) {
        if (!op.containsKey(key)) {
            return;
        }
        if (!(op.get(key) instanceof List<?> list)
                || list.stream().anyMatch(f -> !(f instanceof String))) {
            throw new UsageException(type + " field '" + key + "' must be a JSON array of flag names");
        }
    }

    /** Short rendering of an offending JSON value for usage messages. */
    private static String show(Object value) {
        if (value == null) {
            return "nothing";
        }
        String s = Json.encode(value);
        return s.length() > 40 ? s.substring(0, 40) + "…" : s;
    }

    private static int flagValue(String name) {
        try {
            if (name.toLowerCase(Locale.ROOT).startsWith("0x")) {
                return (int) Long.parseLong(name.substring(2), 16);
            }
            return switch (name.toUpperCase(Locale.ROOT)) {
                case "PUBLIC" -> 0x1;
                case "PRIVATE" -> 0x2;
                case "PROTECTED" -> 0x4;
                case "STATIC" -> 0x8;
                case "FINAL" -> 0x10;
                case "SYNCHRONIZED" -> 0x20;
                case "VOLATILE", "BRIDGE" -> 0x40;
                case "TRANSIENT", "VARARGS" -> 0x80;
                case "NATIVE" -> 0x100;
                case "INTERFACE" -> 0x200;
                case "ABSTRACT" -> 0x400;
                case "STRICT" -> 0x800;
                case "SYNTHETIC" -> 0x1000;
                case "ANNOTATION" -> 0x2000;
                case "ENUM" -> 0x4000;
                case "CONSTRUCTOR" -> 0x10000;
                case "DECLARED_SYNCHRONIZED" -> 0x20000;
                default -> throw new UsageException("unknown access flag '" + name
                        + "' (use a standard dex flag name or a 0x… hex value)");
            };
        } catch (NumberFormatException e) {
            throw new UsageException("bad hex flag value '" + name + "'");
        }
    }

    private static final class OpRewriter extends DexRewriter {
        private final List<Map<String, Object>> ops;
        // F-16: matched counts per OP INDEX (the map keyed by op TYPE made
        // two same-type ops share one count — the second of two
        // replace-const-string ops could never report 0). Identity keys:
        // every bump site iterates the same Map instances held in `ops`.
        // F-46: it really is an IdentityHashMap now. It was a HashMap, which
        // compares the op maps by CONTENT, so two ops with the same fields
        // shared one counter and the second (which can never find anything,
        // the first already rewrote it) reported matched 1.
        final Map<Map<String, Object>, Integer> matchedByOp = new IdentityHashMap<>();
        /** F-49: per op, the signatures of same-named methods its .method header did not select. */
        final Map<Map<String, Object>, List<String>> leftAlone = new IdentityHashMap<>();
        /** op identity → index in ops (F-16). */
        private final Map<Map<String, Object>, Integer> opIndexOf = new IdentityHashMap<>();
        /** class rename map: old dotted name → new dotted name (C1). */
        private final Map<String, String> classRenames = new LinkedHashMap<>();

        /** The dotted names of the classes the input defines. */
        private final Set<String> inputClasses = new HashSet<>();

        OpRewriter(List<Map<String, Object>> ops, List<ClassDef> classes) {
            this.ops = ops;
            for (ClassDef cls : classes) {
                inputClasses.add(cls.getType().getName());
            }
            for (int i = 0; i < ops.size(); i++) {
                opIndexOf.put(ops.get(i), i);
            }
            for (Map<String, Object> op : ops) {
                if ("rename".equals(op.get("op")) && "class".equals(op.get("target"))) {
                    String from = String.valueOf(op.get("class"));
                    String to = String.valueOf(op.get("new_name"));
                    String other = classRenames.putIfAbsent(from, to);
                    if (other != null && !other.equals(to)) {
                        throw new UsageException("two rename ops give class '" + from
                                + "' different names: '" + other + "' and '" + to + "'");
                    }
                }
            }
            refuseCollisions(classes);
        }

        /**
         * A rename onto a name that is taken wrote a dex with two classes of one
         * name, or silently dropped one of two members (the member sets keep the
         * first), both with rc 0. Names swapped or freed in the same pass are fine.
         */
        private void refuseCollisions(List<ClassDef> classes) {
            Map<String, String> taken = new HashMap<>();
            for (ClassDef cls : classes) {
                String from = cls.getType().getName();
                String other = taken.putIfAbsent(retargetClass(from), from);
                if (other != null && !other.equals(from)) {
                    throw new UsageException("rename would give two classes the name '"
                            + retargetClass(from) + "': '" + other + "' and '" + from + "'");
                }
                Set<String> methods = new HashSet<>();
                for (MethodDef m : cls.getMethods()) {
                    String sig = renamedMember("method", from, m.getName()) + m.getProto().getDescriptor();
                    if (!methods.add(sig)) {
                        throw new UsageException("rename would give class '" + from
                                + "' two methods '" + sig + "'");
                    }
                }
                Set<String> fields = new HashSet<>();
                for (FieldDef f : cls.getFields()) {
                    String sig = renamedMember("field", from, f.getName()) + ":" + f.getType().getDescriptor();
                    if (!fields.add(sig)) {
                        throw new UsageException("rename would give class '" + from
                                + "' two fields '" + sig + "'");
                    }
                }
            }
        }

        /** The name member *name* of class *owner* has after this pass's renames. */
        private String renamedMember(String target, String owner, String name) {
            String out = name;
            for (Map<String, Object> op : opsOf("rename")) {
                if (target.equals(op.get("target")) && classHit(op, owner) && matches(op, "name", name)) {
                    out = String.valueOf(op.get("new_name"));
                }
            }
            return out;
        }

        /**
         * Does the op name class *owner* (as the input has it)? Its name after this
         * pass's class rename works too, unless the input has another class there.
         */
        private boolean classHit(Map<String, Object> op, String owner) {
            if (matches(op, "class", owner)) {
                return true;
            }
            String renamed = classRenames.get(owner);
            return renamed != null && !inputClasses.contains(renamed) && matches(op, "class", renamed);
        }

        /** C1: the renamed class for *name*, or *name* when no rename hit it. */
        private String retargetClass(String name) {
            // One step, like every type reference: all renames of a pass apply to
            // the names the input has. Following the chain looped forever on a
            // swap and sent A's callers to C for A->B, B->C.
            return classRenames.getOrDefault(name, name);
        }

        /** The descriptor form of retargetClass: Lcom/poc/B; → Lcom/poc/B2;. */
        private TypeId retargetClass(TypeId type) {
            if (type.isArray()) { // an enum's values() calls [Lcom/poc/B;->clone()
                TypeId element = type.baseType();
                return retargetClass(element).array(type.getArrayDepth());
            }
            String renamed = retargetClass(type.getName());
            return renamed.equals(type.getName()) ? type : TypeId.ofName(renamed);
        }

        /** F-16: one match counts for the op that produced it, by index. */
        private void bump(Map<String, Object> op) {
            Integer idx = opIndexOf.get(op);
            if (idx != null) {
                matchedByOp.merge(op, 1, Integer::sum);
            }
        }

        private boolean matches(Map<String, Object> op, String key, String expected) {
            return op.containsKey(key) && expected != null && expected.equals(op.get(key));
        }

        private List<Map<String, Object>> opsOf(String type) {
            List<Map<String, Object>> out = new ArrayList<>();
            for (Map<String, Object> op : ops) {
                if (type.equals(op.get("op"))) {
                    out.add(op);
                }
            }
            return out;
        }

        @Override
        public Object rewriteReference(ReferenceType type, Object value) {
            Object result = super.rewriteReference(type, value);
            if (type == ReferenceType.STRING) {
                for (Map<String, Object> op : opsOf("replace-const-string")) {
                    String old = String.valueOf(op.get("old"));
                    if (old.equals(result)) {
                        result = String.valueOf(op.get("new"));
                        bump(op);
                    }
                }
            }
            return result;
        }

        @Override
        public TypeId rewriteTypeId(TypeId value) {
            // F-17: array types carry the class name in their element —
            // strip the dimensions, rename the element type, re-wrap. The
            // exact-name match still applies (an element is renamed only
            // when its own name is the op's class), and primitive arrays
            // match nothing. Every type-id occurrence reaches this hook:
            // field types, proto params/returns, annotations, const-class,
            // check-cast, new-instance, instance-of, new-array.
            // A StartLocal debug item may have no type (see StartLocal.of);
            // its name and signature are passed through by DexRewriter, but
            // the type reaches this hook and must stay null.
            if (value == null) {
                return null;
            }
            if (value.isArray()) {
                String elementDescriptor = value.getDescriptor()
                        .substring(value.getArrayDepth());
                if (elementDescriptor.startsWith("L")) {
                    TypeId element = TypeId.of(elementDescriptor);
                    TypeId renamedElement = renamedPlain(element);
                    if (!renamedElement.equals(element)) {
                        return renamedElement.array(value.getArrayDepth());
                    }
                }
                return value;
            }
            return renamedPlain(value);
        }

        private TypeId renamedPlain(TypeId value) {
            TypeId result = value;
            for (Map<String, Object> op : opsOf("rename")) {
                if ("class".equals(op.get("target")) && matches(op, "class", value.getName())) {
                    result = TypeId.ofName(String.valueOf(op.get("new_name")));
                    bump(op);
                }
            }
            return result;
        }

        @Override
        public MethodId rewriteMethodId(MethodId value) {
            MethodId result = value;
            // the parameter and return types follow class renames like the
            // definition's do, or the call no longer matches it
            ProtoId proto = rewriteProtoId(value.getProto());
            for (Map<String, Object> op : opsOf("rename")) {
                if ("method".equals(op.get("target"))
                        && classHit(op, value.getDeclaringClass().getName())
                        && matches(op, "name", value.getName())) {
                    // C1: the declaring class must be the RENAMED class, or the
                    // call site points at a class that no longer exists
                    result = MethodId.of(retargetClass(value.getDeclaringClass()),
                            String.valueOf(op.get("new_name")), proto);
                    bump(op);
                }
            }
            for (Map<String, Object> op : opsOf("retarget-invoke")) {
                if (classHit(op, value.getDeclaringClass().getName())
                        && matches(op, "name", value.getName())) {
                    // retarget-invoke's to_class resolves through class renames too
                    result = MethodId.of(retargetClass(
                            TypeId.ofName(String.valueOf(op.get("to_class")))),
                            value.getName(), proto);
                    bump(op);
                }
            }
            if (result == value) {
                // no rename op hit this id — still retarget the declaring class
                // so a class rename keeps every call site pointing at the new class
                TypeId retargeted = retargetClass(value.getDeclaringClass());
                result = MethodId.of(retargeted, value.getName(), proto);
            }
            return result;
        }

        @Override
        public FieldId rewriteFieldId(FieldId value) {
            FieldId result = value;
            TypeId type = rewriteTypeId(value.getType());
            for (Map<String, Object> op : opsOf("rename")) {
                if ("field".equals(op.get("target"))
                        && classHit(op, value.getDeclaringClass().getName())
                        && matches(op, "name", value.getName())) {
                    // C1: the declaring class must be the RENAMED class
                    result = FieldId.of(retargetClass(value.getDeclaringClass()),
                            String.valueOf(op.get("new_name")), type);
                    bump(op);
                }
            }
            if (result == value) {
                TypeId retargeted = retargetClass(value.getDeclaringClass());
                result = FieldId.of(retargeted, value.getName(), type);
            }
            return result;
        }

        @Override
        public MethodDef rewriteMethodDef(MethodDef value) {
            MethodDef result = super.rewriteMethodDef(value);
            // C1: the DEFINITION must be renamed too — rewriteMethodId only
            // touches the id tables, leaving the method's own name behind
            // (reproduced: outline com.poc.B2 still showed foo after matched:3)
            String originalClass = currentClass.get();
            for (Map<String, Object> op : opsOf("rename")) {
                if ("method".equals(op.get("target"))
                        && classHit(op, originalClass)
                        && matches(op, "name", value.getName())) {
                    result = MethodDef.unchecked(String.valueOf(op.get("new_name")),
                            result.getReturnType(), result.getParameters(), result.getAccessFlags(),
                            result.getHiddenApiFlags(), result.getImplementation(),
                            result.getAnnotations());
                    bump(op);
                }
            }
            for (Map<String, Object> op : opsOf("flip-flags")) {
                if (op.containsKey("method") && classHit(op, ownerName())
                        && matches(op, "method", value.getName())) {
                    // F-18: fold over result's flags — a second flip op
                    // on the same method started from the ORIGINAL flags
                    // and undid the first (clear FINAL then set STATIC
                    // produced public static final)
                    int flags = applyFlags(result.getAccessFlags(), op);
                    result = MethodDef.unchecked(result.getName(), result.getReturnType(),
                            result.getParameters(), flags, result.getHiddenApiFlags(),
                            result.getImplementation(), result.getAnnotations());
                    bump(op);
                }
            }
            for (Map<String, Object> op : opsOf("replace-method-body")) {
                if (classHit(op, ownerName()) && matches(op, "method", value.getName())) {
                    try {
                        String body = String.valueOf(op.get("smali")).strip();
                        // N2: a full ".method … .end method" block is accepted
                        // syntactically, but the vendored Smali cannot parse a
                        // truncated block (reproduced: 'line 4:21: unexpected
                        // end of input') — feed only the inner body to the
                        // synthetic frame below.
                        if (body.startsWith(".method ")) {
                            int headerEnd = body.indexOf('\n');
                            if (headerEnd < 0) {
                                throw new UsageException(
                                        "replace-method-body smali has a .method header "
                                        + "but no body");
                            }
                            // F-49: the header used to be discarded, so a block
                            // written for foo(II)V was installed into foo()V (and
                            // into every other overload named foo) with rc 0 and
                            // matched 1. The header now names the method it
                            // replaces: name and descriptor, as the method has them
                            // before or after this pass's renames. Flags are still
                            // the existing method's (flip-flags changes those).
                            String wanted = headerSignature(body.substring(0, headerEnd));
                            if (wanted == null) {
                                throw new UsageException("replace-method-body smali has a "
                                        + ".method header without a name(params)return "
                                        + "signature: '" + body.substring(0, headerEnd).strip() + "'");
                            }
                            String original = value.getName() + value.getProto().getDescriptor();
                            String current = result.getName() + result.getProto().getDescriptor();
                            if (!wanted.equals(original) && !wanted.equals(current)) {
                                leftAlone.computeIfAbsent(op, k -> new ArrayList<>())
                                        .add(original);
                                continue;
                            }
                            body = body.substring(headerEnd + 1).strip();
                        }
                        if (body.endsWith(".end method")) {
                            body = body.substring(0, body.length()
                                    - ".end method".length()).stripTrailing();
                        }
                        if (!body.startsWith(".method ")) {
                            // the vendored Smali (upstream main) parses full methods
                            // only — wrap a bare body fragment in a synthetic frame
                            // (F-15: the frame carries result's name/proto so a
                            // rename op in the same pass survives)
                            body = ".method public synthetic " + result.getName()
                                    + result.getProto().getDescriptor() + "\n"
                                    + body + "\n.end method";
                        }
                        MethodDef parsed = SmaliIO.parseMethod(body);
                        // N3: the frame's access flags are scaffolding — the flags
                        // accumulated by the earlier ops in THIS pass (result)
                        // are what survive: building from value's flags made the
                        // README's own flip-NATIVE+replace-body pair write a
                        // native method WITH code (a dex the reader refuses).
                        // Changing flags is flip-flags' job; hidden-API flags and
                        // the smali-inexpressible metadata come from result too
                        // (F-19: the parsed frame's empty parameter list used to
                        // drop parameter names and parameter annotations).
                        result = MethodDef.unchecked(result.getName(), result.getReturnType(),
                                result.getParameters(), result.getAccessFlags(),
                                result.getHiddenApiFlags(), parsed.getImplementation(),
                                result.getAnnotations());
                        bump(op);
                    } catch (RuntimeException e) {
                        throw new UsageException("replace-method-body smali parse failed for '"
                                + value.getName() + "': " + e.getMessage());
                    }
                }
            }
            return result;
        }

        @Override
        public FieldDef rewriteFieldDef(FieldDef value) {
            FieldDef result = super.rewriteFieldDef(value);
            // C1: the DEFINITION must be renamed too
            String originalClass = currentClass.get();
            for (Map<String, Object> op : opsOf("rename")) {
                if ("field".equals(op.get("target"))
                        && classHit(op, originalClass)
                        && matches(op, "name", value.getName())) {
                    result = FieldDef.of(String.valueOf(op.get("new_name")), result.getType(),
                            result.getAccessFlags(), result.getHiddenApiFlags(),
                            result.getInitialValue(), result.getAnnotations());
                    bump(op);
                }
            }
            for (Map<String, Object> op : opsOf("flip-flags")) {
                if (op.containsKey("field") && classHit(op, ownerName())
                        && matches(op, "field", value.getName())) {
                    // F-18: fold over result's flags — starting from
                    // value's made the second op on the same field undo
                    // the first
                    int flags = applyFlags(result.getAccessFlags(), op);
                    result = FieldDef.of(result.getName(), result.getType(), flags,
                            result.getHiddenApiFlags(), result.getInitialValue(),
                            result.getAnnotations());
                    bump(op);
                }
            }
            return result;
        }

        private final ThreadLocal<String> currentClass = ThreadLocal.withInitial(() -> "");

        @Override
        public ClassDef rewriteClassDef(ClassDef value) {
            currentClass.set(value.getType().getName());
            ClassDef result = super.rewriteClassDef(value);
            for (Map<String, Object> op : opsOf("flip-flags")) {
                if (!op.containsKey("method") && !op.containsKey("field")
                        && classHit(op, value.getType().getName())) {
                    // F-18: fold over result's flags — two class-level
                    // ops used to keep only the last one
                    int flags = applyFlags(result.getAccessFlags(), op);
                    result = ClassDef.of(result.getType(), flags, result.getSuperclass(),
                            result.getInterfaces(), result.getSourceFile(), result.getFields(),
                            result.getMethods(), result.getAnnotations());
                    bump(op);
                }
            }
            return result;
        }

        private String ownerName() {
            return currentClass.get();
        }

        /**
         * F-49: the {@code name(params)return} token of a smali
         * {@code .method <flags> name(params)return} line, or null when the line has none.
         */
        private static String headerSignature(String headerLine) {
            String line = headerLine;
            int comment = line.indexOf('#');
            if (comment >= 0) {
                line = line.substring(0, comment);
            }
            String[] words = line.strip().split("\\s+");
            String last = words[words.length - 1];
            int open = last.indexOf('(');
            return open > 0 && last.indexOf(')') > open ? last : null;
        }

        private int applyFlags(int current, Map<String, Object> op) {
            int flags = current;
            Object set = op.get("set");
            if (set instanceof List<?> list) {
                for (Object f : list) {
                    flags |= flagValue(String.valueOf(f));
                }
            }
            Object clear = op.get("clear");
            if (clear instanceof List<?> list) {
                for (Object f : list) {
                    flags &= ~flagValue(String.valueOf(f));
                }
            }
            return flags;
        }
    }
}
