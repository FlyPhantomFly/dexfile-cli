package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexOffsets;
import com.v7878.dex.DexVersion;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static io.github.flyphantomfly.dexfilecli.DexHeader.*;
import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;

/**
 * The repair subcommand: makes a dumped dex's header describe its bytes again.
 *
 * <p>It works on raw bytes and never parses the input first, because a wrong
 * file_size is refused by the reader. Everything outside the header's
 * bookkeeping fields is kept byte for byte.
 */
final class RepairCommand {

    private RepairCommand() {
    }

    static Map<String, Object> repair(String input, String outPath) {
        byte[] data = readSingleDexFile(input, "repair");
        DexVersion version = versionAt(data, 0);
        if (version == null) {
            throw new DexIO.NotADexFile("'" + input + "' does not start with a dex magic — repair fixes the header of a "
                    + "dex that starts at byte 0; run extract for one inside a wrapper");
        }
        if (version.isCompact() || version.isDexContainer()) {
            throw new UsageException("repair works on a flat dex, not on " + version.name() + ": "
                    + (version.isCompact() ? "a cdex shares its data section with other dexes"
                    : "a container holds several headers over shared data"));
        }
        int minimum = DexOffsets.headerSize(version);
        if (data.length < minimum) {
            throw new DexIO.InvalidDexFile("the file is " + data.length + " bytes, shorter than the " + minimum
                    + "-byte " + version.name() + " header");
        }
        long headerSize = u32(data, HEADER_SIZE);
        // zero is a wiped field, and the version decides its value; anything
        // else wrong means this is not the header it claims to be
        if (headerSize != 0 && headerSize != minimum) {
            throw new DexIO.InvalidDexFile("header_size is " + headerSize + ", expected " + minimum + " for "
                    + version.name() + " — not a header repair can trust");
        }

        List<Object> warnings = new ArrayList<>();
        byte[] fixed = data.clone();
        long oldSize = u32(data, FILE_SIZE);
        if (oldSize < data.length && oldSize >= minimum && headerSize != 0 && describes(data, 0, oldSize)) {
            // the SHA-1 proves where this dex ends: counting what follows as
            // part of it would break a header that is right
            warnings.add((data.length - oldSize) + " bytes follow the dex: its checksum and signature match without "
                    + "them, so the header was left alone and the bytes were kept");
        } else {
            if (headerSize == 0) {
                put32(fixed, HEADER_SIZE, minimum);
            }
            if (!version.isMilestone() && s32(data, ENDIAN_TAG) == 0) {
                put32(fixed, ENDIAN_TAG, ENDIAN_CONSTANT);
            }
            put32(fixed, FILE_SIZE, data.length);
            System.arraycopy(signature(fixed, 0, fixed.length), 0, fixed, SIGNATURE, FILE_SIZE - SIGNATURE);
            put32(fixed, CHECKSUM, checksum(fixed, 0, fixed.length));
        }

        Map<String, Object> before = fields(data, version);
        Map<String, Object> after = fields(fixed, version);
        List<Object> changed = new ArrayList<>();
        after.forEach((name, value) -> {
            if (!value.equals(before.get(name))) {
                changed.add(name);
            }
        });
        warnings.add("only the header fields were checked: the payload, map_off and data_size are as they were, and "
                + "a dump that is cut short stays cut short");

        String target = outPath != null ? outPath : defaultOut(input, ".repaired.dex");
        // no read-back gate: a damaged payload is not this command's to refuse
        replaceFile(target, fixed, "repair", bytes -> {
        });
        Map<String, Object> out = Json.obj("input", input, "output", target, "version", version.name(),
                "before", before, "after", after, "changed", changed);
        try {
            readAny(fixed, null, null, true);
            out.put("reads_back", true);
        } catch (RuntimeException e) {
            out.put("reads_back", false);
            out.put("read_error", String.valueOf(e.getMessage()));
        }
        out.put("warnings", warnings);
        return out;
    }

    private static Map<String, Object> fields(byte[] data, DexVersion version) {
        Map<String, Object> out = Json.obj("file_size", u32(data, FILE_SIZE), "header_size", u32(data, HEADER_SIZE),
                "checksum", hex(s32(data, CHECKSUM)), "signature", storedSignature(data, 0));
        if (!version.isMilestone()) { // the milestone headers have no endian tag
            out.put("endian_tag", hex(s32(data, ENDIAN_TAG)));
        }
        return out;
    }
}
