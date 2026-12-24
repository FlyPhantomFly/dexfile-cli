package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.immutable.Dex;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

/** The extract subcommand. */
final class ExtractCommand {

    private ExtractCommand() {
    }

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
        List<Object> notes = new ArrayList<>();
        java.util.Set<String> usedEntryNames = new java.util.HashSet<>();

        // sniff: only the first 4 bytes decide zip vs dex (the whole file is
        // never preloaded — R8/C7)
        try (InputStream sniff = Files.newInputStream(Path.of(input))) {
            byte[] magic = new byte[4];
            int n = sniff.readNBytes(magic, 0, 4);
            if (n == 4 && magic[0] == 'P' && magic[1] == 'K' && magic[2] == 3 && magic[3] == 4) {
                try (ZipCompat.Opened opened = ZipCompat.open(Path.of(input))) {
                    ZipFile zip = opened.zip();
                    if (opened.flagCleared()) {
                        notes.add("entries were flagged \"encrypted\"; the flag was cleared to "
                                + "read them, as Android's loader ignores it");
                    }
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
                        // One entry whose name cannot become a folder — "classes.dex/x.dex"
                        // when classes.dex is already a file, or a name the filesystem
                        // refuses — used to abort the whole extract from here, hiding
                        // every real dex and leaving a half-filled folder. Report this
                        // entry and keep going. A failure to make the output folder
                        // itself is still fatal: it is the caller's path, not the
                        // archive's, and no entry could be written.
                        try {
                            Files.createDirectories(target.getParent());
                        } catch (IOException e) {
                            if (target.getParent().equals(out)) {
                                throw new UsageException("cannot create output folder '" + out
                                        + "': " + e.getMessage());
                            }
                            skipped.add(Json.obj("name", entry.getName(), "reason", "cannot_write",
                                    "error", String.valueOf(e.getMessage())));
                            continue;
                        }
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
                    throw new UsageException("cannot read zip '" + input + "': " + DexInput.ioReason(e));
                }
            } else {
                // F-22: check the file size BEFORE reading it — a bare .dex
                // above the cap used to be read fully, then refused
                Path inPath = Path.of(input);
                long fileBytes;
                try {
                    fileBytes = Files.size(inPath);
                } catch (IOException e) {
                    throw new UsageException("cannot read '" + input + "': " + DexInput.ioReason(e));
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
            throw new UsageException("cannot read '" + input + "': " + DexInput.ioReason(e));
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
        if (!notes.isEmpty()) {
            result.put("notes", notes);
        }
        return result;
    }

    /** A streamed read hit the cap (the declared zip size can lie). */
    static final class TooLargeException extends IOException {
        TooLargeException(String message) {
            super(message);
        }
    }

    /** Reads at most capBytes (detected while streaming; the header can lie). */
    static byte[] readBounded(InputStream in, long capBytes, String label) throws IOException {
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
    static String checkEntryName(String entryName, Path outDir) {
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
        // A single path component over 255 bytes is longer than ext4, xfs, apfs
        // and ntfs allow, so the write fails with "File name too long" — and one
        // such asset name used to abort the whole extract before classes.dex was
        // reached. The limit is the archive's problem, not the caller's, so this
        // entry is reported and the rest go on. Deciding by name keeps every
        // other write failure (a directory in the way, a full disk) the usage
        // error it has always been.
        for (Path part : Path.of(entryName)) {
            if (part.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8).length > 255) {
                return "cannot_write";
            }
        }
        return null;
    }

    /** A dex or container blob that does not read; the cause is the library's error. */
    static final class UnreadableDexException extends RuntimeException {
        UnreadableDexException(RuntimeException cause) {
            super(cause);
        }
    }

    /** The first of name, name.dup1.dex, name.dup2.dex, … that is not reserved yet; reserves it. */
    static String reserveName(String name, java.util.Set<String> reserved) {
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

    static List<Object> extractDexBlob(byte[] data, String label, String dir, Integer apiOverride, String era,
                                               java.util.Set<String> reserved) {
        List<Object> out = new ArrayList<>();
        DexVersion v = versionAt(data, 0);
        if (v != null && v.isDexContainer()) {
            requirePin(v, apiOverride, era); // outside the try: a bad pin is not a broken entry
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
            if (rr.headerOffset() != 0) {
                // A wrapped dex (a vdex, a packer's own container): the bytes to
                // write are the dex's own, from the magic to its file_size, and
                // there may be several. Writing `data` here copied the whole
                // wrapper — a 19 MB "boot-framework.vdex.dex" starting "vdex019",
                // which no dex tool reads — and mentioned only the first dex.
                return extractWrapped(data, label, dir, apiOverride, era, reserved);
            }
            info = Json.obj("version", rr.version().name(), "classes", rr.cache().getClasses().size());
        } catch (DexIO.InvalidDexFile e) {
            // a dex magic at offset 0 that does not read: broken, not "not a dex"
            throw new UnreadableDexException(e);
        } catch (UsageException e) {
            throw e; // a pinned --api/--era that cannot read it: the caller's mistake, not the entry's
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

    /**
     * Write each dex a wrapper holds, cut to that dex's own {@code file_size}.
     *
     * <p>A compact dex (cdex) keeps its strings and code in a shared data
     * section outside its own {@code file_size}, so the slice is not a dex that
     * reads on its own. Such a part is reported, not written, and the note says
     * to run {@code convert}, which rebuilds it as a standard dex.
     */
    static List<Object> extractWrapped(byte[] data, String label, String dir, Integer apiOverride,
                                       String era, java.util.Set<String> reserved) {
        List<Object> out = new ArrayList<>();
        List<DexInput.Blob> blobs = DexInput.wrappedBlobs(data, apiOverride, era, false);
        String base = label.endsWith(".dex") ? label.substring(0, label.length() - 4) : label;
        for (int i = 0; i < blobs.size(); i++) {
            DexInput.Blob blob = blobs.get(i);
            String wanted = blobs.size() == 1 ? base + ".dex" : base + ".part" + i + ".dex";
            String name = reserveName(wanted, reserved);
            String path = Path.of(dir, name).toString();
            Map<String, Object> info = Json.obj(
                    "version", blob.version().name(),
                    "classes", blob.read().cache().getClasses().size(),
                    "offset", "0x" + Integer.toHexString(blob.offset()));
            if (blob.version().isCompact() || blob.fileSize() <= 0) {
                // nothing is written: a copy that does not read as a dex is worse
                // than an honest refusal
                info.put("written", false);
                info.put("reason", blob.version().isCompact()
                        ? "a compact dex keeps its data in a shared section outside its own "
                          + "file_size, so these bytes are not a dex on their own — run convert "
                          + "to rebuild it as a standard dex"
                        : "the dex header's file_size does not describe bytes this file holds");
                out.add(info);
                continue;
            }
            byte[] slice = java.util.Arrays.copyOfRange(data, blob.offset(),
                    blob.offset() + blob.fileSize());
            if (!name.equals(wanted)) {
                info.put("renamed_from", wanted);
            }
            info.put("wrapped_part", true);
            writeFile(path, slice);
            out.add(Json.obj("name", name, "path", path, "info", info));
        }
        return out;
    }
}
