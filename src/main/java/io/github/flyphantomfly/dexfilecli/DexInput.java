package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.ReadOptions;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.rewriter.LegacyRewriter;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import static io.github.flyphantomfly.dexfilecli.DexOutput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

/** Reading: a flat dex, a dex 041 container, or a dex found by a magic scan inside another file. */
final class DexInput {

    private DexInput() {
    }

    record ReadResult(DexIO.DexReaderCache cache, Dex dex, DexVersion version,
                      String detected, int headerOffset, int api, String era) {
    }

    static ReadOptions readOptions(DexVersion version, Integer apiOverride, String era) {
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
     * Why a pinned --api or --era cannot read *version*, or null when it can.
     * Without this check a pin outside the version's api window reached the
     * library: --era dalvik on DEX038+ left an empty read ladder (a raw
     * IndexOutOfBoundsException, exit 1), and --api 21 on a container came
     * back as invalid_dex, as if the file were broken.
     */
    static String pinConflict(DexVersion version, Integer apiOverride, String era) {
        int min = version.getMinApi();
        int max = version.getMaxApi();
        String needs = version.name() + " needs api " + (min == max ? String.valueOf(min)
                : max == Integer.MAX_VALUE ? min + " or later" : min + ".." + max);
        if (apiOverride != null && (apiOverride < min || apiOverride > max)) {
            return "--api " + apiOverride + " cannot read this input: " + needs;
        }
        if ("dalvik".equals(era) && (apiOverride != null ? apiOverride : min) > 20) {
            return "--era dalvik reads api 20 and earlier, " + (apiOverride != null
                    ? "not --api " + apiOverride : "and " + needs);
        }
        if ("art".equals(era) && (apiOverride != null ? apiOverride < 19 : max < 21)) {
            return "--era art reads api 19 and later (21 and later without --api), " + (apiOverride != null
                    ? "not --api " + apiOverride : "and " + needs);
        }
        return null;
    }

    /** A pinned --api or --era that cannot read *version* is a usage error. */
    static void requirePin(DexVersion version, Integer apiOverride, String era) {
        String conflict = pinConflict(version, apiOverride, era);
        if (conflict != null) {
            throw new UsageException(conflict);
        }
    }

    /**
     * Read-API ladder: odex/hiddenapi interpretation depends on targetApi, and
     * minApi alone can be too low (e.g. a standard 035 dex carrying ART markers
     * refuses targetApi=1). Try modern interpretations first; the first that
     * reads wins. With --era, only that runtime family is tried.
     */
    static int[] apiLadder(DexVersion version, Integer apiOverride, String era) {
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
    static ReadResult tryRead(byte[] data, DexVersion version, int dataOffset,
                                      int contentOffset, int api, String era, boolean deep,
                                      List<String> errors) {
        DexIO.DexReaderCache cache;
        try {
            // embedded dexes are read by slicing the buffer at the magic (data_offset)
            // — DexReader rejects a non-zero header_offset for anything but containers
            cache = DexIO.readCache(readOptions(version, api, era), data, dataOffset, 0, contentOffset);
        } catch (RuntimeException e) {
            errors.add("api " + api + ": " + reason(e));
            return null;
        }
        if (deep) {
            try {
                for (ClassDef cls : cache.getClasses()) {
                    cls.getFields();
                    cls.getMethods();
                }
            } catch (RuntimeException e) {
                errors.add("api " + api + ": " + reason(e));
                return null;
            }
        }
        String how = (dataOffset == 0 ? "flat" : "wrapped@" + Integer.toHexString(dataOffset))
                + (contentOffset != 0 ? "/content@" + Integer.toHexString(contentOffset) : "");
        return new ReadResult(cache, cacheToDex(cache), version, how, dataOffset, api, era);
    }

    /** The library's message with the cause it wraps: "Failed to read class_defs item 7" alone says too little. */
    private static String reason(RuntimeException e) {
        Throwable root = e;
        while (root.getCause() != null) {
            root = root.getCause();
        }
        String message = String.valueOf(e.getMessage());
        return root == e || root.getMessage() == null || message.contains(root.getMessage())
                ? message : message + ": " + root.getMessage();
    }

    static ReadResult readAny(byte[] data, Integer apiOverride, String era, boolean deep) {
        DexVersion atZero = versionAt(data, 0);
        if (atZero != null) {
            requirePin(atZero, apiOverride, era);
        }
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
                            + errors.get(errors.size() - 1)
                            + (errors.get(errors.size() - 1).contains("Implementation is null")
                            ? " — a method that should have code has none; coverage lists them" : ""));
        }
        // magic scan: packer-shuffled dex, cdex inside vdex, any wrapped form
        List<Integer> candidates = new ArrayList<>();
        for (int off = 0; off + 8 <= data.length; off++) {
            if (versionAt(data, off) != null) {
                candidates.add(off);
            }
        }
        List<String> found = new ArrayList<>();
        String pinned = null;
        for (int off : candidates) {
            DexVersion v = versionAt(data, off);
            if (found.size() < 8) {
                found.add(v.name() + "@" + Integer.toHexString(off));
            }
            String conflict = pinConflict(v, apiOverride, era);
            if (conflict != null) {
                pinned = pinned != null ? pinned : conflict;
                continue; // the pin rules this candidate out; another may still read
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
        if (!found.isEmpty() && errors.isEmpty()) {
            // every candidate was ruled out by the pin, none was tried
            throw new UsageException(pinned + " (dex magic found at " + String.join(", ",
                    found.subList(0, Math.min(3, found.size()))) + ")");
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

    /** One dex found inside a wrapper, and where it sits. */
    record Blob(int offset, int fileSize, DexVersion version, ReadResult read) {
    }

    /** header_item.file_size, 32 bytes into a dex header; -1 when it is not usable. */
    static int dexFileSize(byte[] data, int off) {
        if (off < 0 || off + 36 > data.length) {
            return -1;
        }
        long size = (data[off + 32] & 0xFFL)
                | ((data[off + 33] & 0xFFL) << 8)
                | ((data[off + 34] & 0xFFL) << 16)
                | ((data[off + 35] & 0xFFL) << 24);
        if (size < 0x70 || off + size > data.length) {
            return -1; // a header that does not describe bytes this file holds
        }
        return (int) size;
    }

    /**
     * Every readable dex inside a wrapper, in file order.
     *
     * <p>{@link #readAny} returns the first blob its magic scan can read, so a
     * vdex holding several dexes was reported — and extracted — as if it held
     * one, and the rest were not mentioned at all. This reports them all.
     *
     * <p>A candidate that falls inside a blob already read is skipped: a dex's
     * own string data can contain the eight bytes of a dex magic, and such a
     * match is not another dex.
     */
    static List<Blob> wrappedBlobs(byte[] data, Integer apiOverride, String era, boolean deep) {
        List<Blob> out = new ArrayList<>();
        int covered = -1;
        for (int off = 0; off + 8 <= data.length; off++) {
            if (off <= covered) {
                continue;
            }
            DexVersion v = versionAt(data, off);
            if (v == null || v.isDexContainer() || pinConflict(v, apiOverride, era) != null) {
                continue;
            }
            List<String> errors = new ArrayList<>();
            ReadResult rr = null;
            for (int api : apiLadder(v, apiOverride, era)) {
                rr = tryRead(data, v, off, 0, api, era, deep, errors);
                if (rr != null) {
                    break;
                }
            }
            if (rr == null) {
                continue;
            }
            int size = dexFileSize(data, off);
            out.add(new Blob(off, size, v, rr));
            if (size > 0) {
                covered = off + size - 1;
            }
        }
        return out;
    }

    static DexVersion versionAt(byte[] data, int off) {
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


    /**
     * Read the id tables now, while the caller is still inside its try.
     *
     * <p>The reader is lazy: a bad {@code string_ids}, {@code type_ids},
     * {@code field_ids} or {@code method_ids} offset only throws when a command
     * first walks that table, which happens inside the visitor — past the
     * per-entry catch. One such entry therefore failed {@code strings},
     * {@code xrefs} and {@code methods} for a whole APK, while a bad class or
     * bad code in the same entry was reported in {@code skipped} as the README
     * promises. Touching the tables here costs a bounded read and puts the
     * failure where it can be reported per entry.
     */
    static void readIdTables(ReadResult rr) {
        DexIO.DexReaderCache cache = rr.cache();
        if (cache == null) {
            return;
        }
        // The accessors hand back lazily-filled views: the bad offset only
        // throws as the items are read, so each table must be walked here, not
        // merely asked for. (`size()` comes from the header and reads nothing.)
        for (Object ignored : cache.getStrings()) {
            // read it
        }
        for (Object ignored : cache.getTypes()) {
            // read it
        }
        for (Object ignored : cache.getFields()) {
            // read it
        }
        for (Object ignored : cache.getMethods()) {
            // read it
        }
    }

    static Dex cacheToDex(DexIO.DexReaderCache cache) {
        // Dex.of() re-validates access flags and rejects real-world quirks (e.g. fields
        // carrying the 0x20 bit inside vdex-era cdex); Dex.raw() trusts the reader
        return Dex.raw(cache.getClasses());
    }

    /** Containers carry multiple parts — model-level surgery needs a single dex. */
    static void requireSingleDex(ReadResult rr, String command) {
        if (rr.cache() == null || rr.dex() == null) {
            throw new UsageException(
                    "the input is a dex 041 container (" + rr.detected() + ") — " + command
                    + " works on a single dex; run extract or convert first");
        }
    }

    /**
     * Say what went wrong, not just where.
     *
     * <p>{@code NoSuchFileException.getMessage()} is the bare path, so a missing
     * input read "cannot read 'nofile.dex': nofile.dex" — the same shape as a
     * real read error, and no help at all.
     */
    static String ioReason(IOException e) {
        if (e instanceof java.nio.file.NoSuchFileException) {
            return "no such file";
        }
        if (e instanceof java.nio.file.AccessDeniedException) {
            return "permission denied";
        }
        if (e instanceof java.nio.file.FileSystemException fse
                && (fse.getReason() == null || fse.getReason().isBlank())) {
            return e.getClass().getSimpleName();
        }
        String message = e.getMessage();
        return message == null || message.isBlank() ? e.getClass().getSimpleName() : message;
    }

    /**
     * Read a file for a command that works on one dex, refusing a zip.
     *
     * <p>{@code info}, {@code convert}, {@code split} and {@code merge} take a
     * dex, not an APK — the README says which commands take an APK, and these
     * are not among them. A compressed APK failed {@code not_a_dex} anyway, but
     * one whose dexes are <em>stored</em> carries their bytes verbatim, so the
     * magic scan found the first dex and the answer was given as if that dex
     * were the whole file: three classes of four, exit 0, the only hint a
     * {@code detected: wrapped@8c}. Refuse it and name the way through.
     */
    static byte[] readSingleDexFile(String path, String command) {
        if (isApk(path)) {
            throw new UsageException("'" + path + "' is a zip (APK or JAR) and " + command
                    + " works on a single dex: run extract on it first, then " + command
                    + " on a dex it writes");
        }
        return readFile(path);
    }

    static byte[] readFile(String path) {
        try {
            return Files.readAllBytes(Path.of(path));
        } catch (IOException e) {
            throw new UsageException("cannot read '" + path + "': " + ioReason(e));
        }
    }

    /**
     * 009/013 models carry the era's *legacy* instruction set (the m-prefixed
     * opcodes — standard for their day, not odex); the library's LegacyRewriter
     * converts them to the modern set so a standard write works.
     */
    static Dex toModernIfNeeded(DexVersion version, Dex dex) {
        if (!version.isMilestone()) {
            return dex;
        }
        return new LegacyRewriter().rewriteDex(dex);
    }

    // ── every dex of an input: a file, the parts of a container, the entries of an APK ──

    /**
     * One dex of an input. *dex* names it inside the input (null for a plain dex
     * file, "part0" in a container, "classes2.dex" or "classes.dex#part0" in an
     * APK); *entry* is the APK entry alone, the name dex_swap wants. *data* is
     * the file or entry it was read from, which the reader holds on to anyway.
     */
    record DexUnit(String dex, String entry, ReadResult rr, byte[] data) {
        /** Puts the dex name into a result row, when there is one. */
        Map<String, Object> label(Map<String, Object> row) {
            if (dex != null) {
                row.put("dex", dex);
            }
            return row;
        }
    }

    /**
     * The names ART loads: classes.dex, then classes2.dex, classes3.dex and on.
     * The old pattern, classes(\d*).dex, also took classes1.dex and classes02.dex,
     * which ART never opens; they sorted onto the index of classes.dex and
     * classes2.dex, and the one earlier in the zip hid the one ART loads.
     */
    private static final java.util.regex.Pattern APK_DEX =
            java.util.regex.Pattern.compile("classes([2-9]|[1-9]\\d+)?\\.dex");

    static boolean isApk(String input) {
        try (InputStream in = Files.newInputStream(Path.of(input))) {
            byte[] magic = in.readNBytes(4);
            return magic.length == 4 && magic[0] == 'P' && magic[1] == 'K' && magic[2] == 3 && magic[3] == 4;
        } catch (IOException e) {
            throw new UsageException("cannot read '" + input + "': " + DexInput.ioReason(e));
        }
    }

    /** The parts of a container, or the one dex anything else reads as. */
    static List<ReadResult> readParts(byte[] data, Integer apiOverride, String era, boolean deep) {
        DexVersion v = versionAt(data, 0);
        if (v == null || !v.isDexContainer()) {
            return List.of(readAny(data, apiOverride, era, deep));
        }
        requirePin(v, apiOverride, era);
        int api = apiOverride != null ? apiOverride : v.getMinApi();
        List<ReadResult> out = new ArrayList<>();
        int header = 0;
        for (DexIO.DexReaderCache cache : DexIO.readDexContainerCache(readOptions(v, apiOverride, era), data, 0)) {
            if (deep) {
                for (ClassDef cls : cache.getClasses()) {
                    cls.getMethods();
                }
            }
            out.add(new ReadResult(cache, cacheToDex(cache), v, "part" + out.size(), header, api, era));
            header += DexHeader.s32(data, header + DexHeader.FILE_SIZE); // as the reader steps through them
        }
        return out;
    }

    /** The dex entries of an APK that ART loads, in load order. */
    static List<ZipEntry> apkDexEntries(ZipFile zip, String input) {
        TreeMap<Integer, ZipEntry> entries = new TreeMap<>();
        for (ZipEntry e : java.util.Collections.list(zip.entries())) {
            var m = APK_DEX.matcher(e.getName());
            if (m.matches() && (m.group(1) == null || m.group(1).length() < 6)) {
                entries.putIfAbsent(m.group(1) == null ? 1 : Integer.parseInt(m.group(1)), e);
            }
        }
        if (entries.isEmpty()) {
            throw new DexIO.NotADexFile("no classes*.dex entries inside '" + input + "'");
        }
        return List.copyOf(entries.values());
    }

    /**
     * Hands every dex of *input* to *visitor*, in load order, until it answers
     * false; one APK entry is in memory at a time. An entry that cannot be read
     * goes to *skipped*, or fails the call when *skipped* is null.
     *
     * A shallow read of an APK entry leaves broken classes to the caller. Outside
     * an APK the read is always deep: odex and cdex need it to pick the api.
     */
    static void visit(String input, Integer apiOverride, String era, boolean deep, List<Object> skipped,
                      java.util.function.Predicate<DexUnit> visitor) {
        if (!isApk(input)) {
            byte[] data = readFile(input);
            List<ReadResult> parts = readParts(data, apiOverride, era, true);
            boolean container = parts.get(0).version().isDexContainer();
            for (ReadResult rr : parts) {
                if (!visitor.test(new DexUnit(container ? rr.detected() : null, null, rr, data))) {
                    return;
                }
            }
            return;
        }
        try (ZipCompat.Opened opened = ZipCompat.open(Path.of(input))) {
            ZipFile zip = opened.zip();
            for (ZipEntry e : apkDexEntries(zip, input)) {
                List<ReadResult> parts;
                byte[] data;
                try (InputStream in = zip.getInputStream(e)) {
                    data = ExtractCommand.readBounded(in,
                            ExtractCommand.DEFAULT_MAX_ENTRY_MB * 1024L * 1024L, e.getName());
                    DexVersion v = versionAt(data, 0);
                    parts = readParts(data, apiOverride, era, deep || v == null || v.isCompact());
                    for (ReadResult rr : parts) {
                        readIdTables(rr);
                    }
                } catch (IOException | RuntimeException ex) {
                    if (ex instanceof UsageException usage) {
                        throw usage; // a pinned --api/--era the entry cannot be read with
                    }
                    if (skipped == null) {
                        throw new DexIO.InvalidDexFile(e.getName() + ": " + ex.getMessage());
                    }
                    skipped.add(Json.obj("name", e.getName(), "error", String.valueOf(ex.getMessage())));
                    continue;
                }
                boolean container = parts.get(0).version().isDexContainer();
                for (ReadResult rr : parts) {
                    String name = container ? e.getName() + "#" + rr.detected() : e.getName();
                    if (!visitor.test(new DexUnit(name, e.getName(), rr, data))) {
                        return;
                    }
                }
            }
        } catch (IOException e) {
            throw new UsageException("cannot read zip '" + input + "': " + DexInput.ioReason(e));
        }
    }

    static List<DexUnit> load(String input, Integer apiOverride, String era, boolean deep, List<Object> skipped) {
        List<DexUnit> out = new ArrayList<>();
        visit(input, apiOverride, era, deep, skipped, out::add);
        if (out.isEmpty()) {
            throw new DexIO.InvalidDexFile("no dex inside '" + input + "' reads: " + Json.encode(skipped));
        }
        return out;
    }

    /** A class and the dex it was found in. */
    record FoundClass(DexUnit unit, ClassDef cls) {
    }

    /** The first definition of a class, the one the runtime loads. */
    static FoundClass findClass(String input, String classArg, Integer apiOverride, String era) {
        String want = dottedName(classArg);
        FoundClass[] found = new FoundClass[1];
        List<Object> skipped = new ArrayList<>();
        visit(input, apiOverride, era, false, skipped, unit -> {
            DexIO.DexReaderCache cache = unit.rr().cache();
            for (int i = 0; i < cache.getClassHeaderCount(); i++) {
                if (cache.getClassHeader(i).getType().getName().equals(want)) {
                    try {
                        found[0] = new FoundClass(unit, cache.getClass(i));
                    } catch (RuntimeException e) {
                        throw new DexIO.InvalidDexFile("class '" + want + "' does not read: " + e.getMessage(), e);
                    }
                    return false;
                }
            }
            return true;
        });
        if (found[0] == null) {
            throw new UsageException("class '" + want + "' not found in '" + input + "'"
                    + (skipped.isEmpty() ? "" : "; these entries do not read: " + Json.encode(skipped)));
        }
        return found[0];
    }
}
