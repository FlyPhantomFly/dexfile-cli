package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexOffsets;
import com.v7878.dex.DexVersion;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.zip.Adler32;

/**
 * The bookkeeping fields of a dex header, read and computed from raw bytes.
 *
 * <p>Every version from 007 to 041 keeps them in the same place: checksum at
 * 8, signature at 12, file_size at 32, header_size at 36. The signature is the
 * SHA-1 of everything from file_size on, the checksum the Adler-32 of
 * everything from the signature on.
 */
final class DexHeader {

    static final int CHECKSUM = DexOffsets.CHECKSUM_OFFSET;
    static final int SIGNATURE = DexOffsets.SIGNATURE_OFFSET;
    static final int FILE_SIZE = DexOffsets.FILE_SIZE_OFFSET;
    static final int HEADER_SIZE = DexOffsets.HEADER_SIZE_OFFSET;
    static final int ENDIAN_TAG = DexOffsets.ENDIAN_TAG_OFFSET;
    static final int ENDIAN_CONSTANT = 0x12345678;

    private DexHeader() {
    }

    static int s32(byte[] data, int off) {
        return ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).getInt(off);
    }

    static long u32(byte[] data, int off) {
        return s32(data, off) & 0xFFFFFFFFL;
    }

    static int u16(byte[] data, int off) {
        return (data[off] & 0xFF) | (data[off + 1] & 0xFF) << 8;
    }

    static void put32(byte[] data, int off, int value) {
        ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN).putInt(off, value);
    }

    /** The signature a dex of *size* bytes at *off* should carry. */
    static byte[] signature(byte[] data, int off, int size) {
        try {
            MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            sha1.update(data, off + FILE_SIZE, size - FILE_SIZE);
            return sha1.digest();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // every JRE has SHA-1
        }
    }

    /** The checksum a dex of *size* bytes at *off* should carry; it covers the signature. */
    static int checksum(byte[] data, int off, int size) {
        Adler32 adler = new Adler32();
        adler.update(data, off + SIGNATURE, size - SIGNATURE);
        return (int) adler.getValue();
    }

    static String storedSignature(byte[] data, int off) {
        return HexFormat.of().formatHex(data, off + SIGNATURE, off + FILE_SIZE);
    }

    static String hex(int checksum) {
        return String.format("%08x", checksum);
    }

    /** Whether *data* at *off* holds a dex of *size* bytes whose checksum and signature both match. */
    static boolean describes(byte[] data, int off, long size) {
        return size >= HEADER_SIZE && size <= data.length - off
                && s32(data, off + CHECKSUM) == checksum(data, off, (int) size)
                && storedSignature(data, off).equals(HexFormat.of().formatHex(signature(data, off, (int) size)));
    }

    /**
     * The header fields that do not match the bytes of the dex at *off*, one
     * row each. *available* is how many bytes the input gives this dex when
     * that is known from outside the header, or -1. A cdex answers null: its
     * checksum also covers a data section other dexes share.
     */
    static List<Object> mismatches(byte[] data, int off, DexVersion version, int available) {
        if (version.isCompact()) {
            return null;
        }
        List<Object> out = new ArrayList<>();
        long size = u32(data, off + FILE_SIZE);
        if (available >= 0 && size != available) {
            out.add(row("file_size", size, available));
        }
        int headerSize = DexOffsets.headerSize(version);
        if (u32(data, off + HEADER_SIZE) != headerSize) {
            out.add(row("header_size", u32(data, off + HEADER_SIZE), headerSize));
        }
        if (size >= headerSize && size <= data.length - off) {
            int checksum = checksum(data, off, (int) size);
            if (s32(data, off + CHECKSUM) != checksum) {
                out.add(row("checksum", hex(s32(data, off + CHECKSUM)), hex(checksum)));
            }
            String signature = HexFormat.of().formatHex(signature(data, off, (int) size));
            if (!storedSignature(data, off).equals(signature)) {
                out.add(row("signature", storedSignature(data, off), signature));
            }
        }
        return out;
    }

    private static Map<String, Object> row(String field, Object stored, Object computed) {
        return Json.obj("field", field, "stored", stored, "computed", computed);
    }
}
