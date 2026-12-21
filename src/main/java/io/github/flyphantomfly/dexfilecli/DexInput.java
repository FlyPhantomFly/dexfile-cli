package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.ReadOptions;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.rewriter.LegacyRewriter;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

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

    static ReadResult readAny(byte[] data, Integer apiOverride, String era, boolean deep) {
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

    static byte[] readFile(String path) {
        try {
            return Files.readAllBytes(Path.of(path));
        } catch (IOException e) {
            throw new UsageException("cannot read '" + path + "': " + e.getMessage());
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
}
