package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.immutable.Dex;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

/** Writing: options per target and era, and the write that reads its own output back before it replaces a file. */
final class DexOutput {

    private DexOutput() {
    }

    static WriteOptions writeOptions(DexVersion target) {
        return writeOptions(target, null);
    }

    record WriteOpts(WriteOptions opts, int api, boolean art) {
    }

    static WriteOptions writeOptions(DexVersion target, Integer apiOverride) {
        return writeOptionsEx(target, apiOverride, null).opts();
    }

    /**
     * Write options with the era pinned: --era dalvik caps the effective api at
     * 20 (art=false), --era art floors it at 21 (art=true) — matching the read
     * ladder's family filter. Without --era the api/art follow the target
     * version (or the explicit --api override).
     */
    static WriteOpts writeOptionsEx(DexVersion target, Integer apiOverride, String era) {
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

    static void writeFile(String path, byte[] data) {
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
     * Write a full dex, mapping the remaining constraint failure to an honest
     * error: with odex instructions enabled and legacy instructions rewritten,
     * this only fires for genuinely incompatible target choices.
     */
    static ReadResult writeDex(String path, WriteOptions opts, Dex dex, DexVersion version,
                                 List<String> ambiguousOps, List<Integer> ambiguousBytes) {
        return writeDex(path, opts, dex, version, ambiguousOps, ambiguousBytes, null);
    }

    static ReadResult writeDex(String path, WriteOptions opts, Dex dex, DexVersion version,
                                 List<String> ambiguousOps, List<Integer> ambiguousBytes,
                                 String command) {
        return writeVerifiedDex(path, encodeDex(opts, List.of(dex), ambiguousOps, ambiguousBytes, command), command);
    }

    /** The bytes of one dex, or of a container when the target version is one and there are several. */
    static byte[] encodeDex(WriteOptions opts, List<Dex> parts, List<String> ambiguousOps,
                            List<Integer> ambiguousBytes, String command) {
        try {
            return parts.size() == 1 ? DexIO.write(opts, parts.get(0))
                    : DexIO.writeDexContainer(opts, parts.toArray(new Dex[0]));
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
    }

    /**
     * Sweep item M: EVERY dex write path is validated before it replaces
     * anything. The bytes are written to a staging sibling, read back with
     * the deep reader, and only then moved onto the target path — a write
     * the reader refuses (or that cannot be staged) leaves the target with
     * its previous bytes and fails with a structured error instead of
     * exiting 0 with a corrupt dex.
     */
    static ReadResult writeVerifiedDex(String path, byte[] out, String command) {
        ReadResult[] first = new ReadResult[1];
        replaceFile(path, out, command, written -> first[0] = readBack(written, command, path).get(0));
        return first[0];
    }

    /**
     * Stage *out* beside *path*, hand the staged bytes to *verify*, and move
     * them into place; anything that fails leaves the target as it was.
     */
    static void replaceFile(String path, byte[] out, String command, Consumer<byte[]> verify) {
        Path dest = Path.of(path);
        // A symlink names the file it points at. Moving the staging file onto
        // the link replaced the link with a regular file and left the real file
        // unpatched, so `patch` without --out on a linked dex reported ok and
        // changed nothing that mattered. Resolve the link first and patch what
        // it names, which is what every other tool writing in place does.
        if (Files.isSymbolicLink(dest)) {
            try {
                dest = dest.toRealPath();
            } catch (IOException e) {
                throw new UsageException("cannot follow the symlink '" + path + "': "
                        + DexInput.ioReason(e));
            }
        }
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
        try {
            verify.accept(written);
        } catch (RuntimeException e) {
            try {
                Files.deleteIfExists(staging);
            } catch (IOException ignored) {
                // as above
            }
            throw e;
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
    }

    /** Every dex in *bytes*, read deeply; a write that does not read back is an error. */
    static List<ReadResult> readBack(byte[] bytes, String command, String path) {
        try {
            return readParts(bytes, null, null, true);
        } catch (RuntimeException e) {
            String message = "the " + (command != null ? command : "write") + " output does not read back ("
                    + e.getMessage() + ") — no output was written to '" + path + "'";
            if (e instanceof DexIO.NotADexFile) {
                throw new DexIO.NotADexFile(message);
            }
            if (e instanceof DexIO.InvalidDexFile) {
                throw new DexIO.InvalidDexFile(message);
            }
            throw new UsageException(message);
        }
    }

    /** {@code Lcom/x/Foo;} as smali prints it, or {@code com.x.Foo}: both name the class. */
    static String dottedName(String name) {
        if (name.length() > 2 && name.startsWith("L") && name.endsWith(";")) {
            return name.substring(1, name.length() - 1).replace('/', '.');
        }
        // A bare name written with slashes is the internal form smali and
        // baksmali print, and people paste it: "xrefs --class t/If" used to
        // match nothing and answer total 0, as if the class were absent. A
        // descriptor keeps its slashes — "[Lt/If;" is not a bare name.
        if (name.indexOf('/') >= 0 && name.indexOf('[') < 0 && name.indexOf(';') < 0) {
            return name.replace('/', '.');
        }
        return name;
    }

    static String defaultOut(String input, String suffix) {
        String stem = input;
        for (String ext : new String[]{".apk", ".dex", ".vdex", ".cdex", ".jar", ".smali"}) {
            if (stem.toLowerCase(Locale.ROOT).endsWith(ext)) {
                stem = stem.substring(0, stem.length() - ext.length());
                break;
            }
        }
        return stem + suffix;
    }


    /** The versions `convert --to` advertises. The dev writer supports the four
     * milestones as same-version round-trips; the modern versions and cdex are
     * cross-version targets. */
    static final Set<DexVersion> CONVERT_TARGETS = Set.of(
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

    static DexVersion tryVersion(String name) {
        try {
            return DexVersion.valueOf(name);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    static String shortVer(DexVersion v) {
        return v.name().replace("DEX", "").toLowerCase(Locale.ROOT);
    }

    static String stripDex(String path) {
        return path.toLowerCase(Locale.ROOT).endsWith(".dex")
                ? path.substring(0, path.length() - 4) : path;
    }
}
