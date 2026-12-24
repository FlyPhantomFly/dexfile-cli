package io.github.flyphantomfly.dexfilecli;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.zip.ZipFile;

/**
 * Opening an APK the way Android's loader does, not the way {@link ZipFile} insists on.
 *
 * <p>Setting bit 0 of a zip entry's general-purpose flags marks it "encrypted".
 * ART ignores the bit — {@code dalvikvm64 -cp} runs classes out of such an APK
 * on a real device — but {@code ZipFile} refuses the whole archive with
 * {@code invalid CEN header (encrypted entry)}. Because the bit costs an
 * attacker nothing and blocks every stock Java and Python zip reader, packers
 * set it precisely to stop tools like this one.
 *
 * <p>When, and only when, {@code ZipFile} refuses an archive for that reason,
 * {@link #open} retries on a temporary copy with the bit cleared in both the
 * local file headers and the central directory. The copy is deleted when the
 * returned handle is closed. Nothing else about the archive is touched, so a
 * genuinely corrupt zip still fails as before.
 */
final class ZipCompat {

    private ZipCompat() {
    }

    /** A {@link ZipFile} whose temporary copy, if one was needed, is deleted on close. */
    static final class Opened implements AutoCloseable {
        private final ZipFile zip;
        private final Path temporary;
        private final boolean flagCleared;

        private Opened(ZipFile zip, Path temporary, boolean flagCleared) {
            this.zip = zip;
            this.temporary = temporary;
            this.flagCleared = flagCleared;
        }

        ZipFile zip() {
            return zip;
        }

        /** Whether the archive only opened after the "encrypted" bit was cleared. */
        boolean flagCleared() {
            return flagCleared;
        }

        @Override
        public void close() throws IOException {
            try {
                zip.close();
            } finally {
                if (temporary != null) {
                    Files.deleteIfExists(temporary);
                }
            }
        }
    }

    /**
     * Open {@code input}, working around the fake "encrypted" flag if that is what
     * stops {@link ZipFile}.
     *
     * @throws IOException if the archive cannot be read for any other reason
     */
    static Opened open(Path input) throws IOException {
        try {
            return new Opened(new ZipFile(input.toFile()), null, false);
        } catch (IOException first) {
            if (!looksLikeFakeEncryption(first)) {
                throw first;
            }
            Path copy = Files.createTempFile("dexfile-cli-unflagged-", ".zip");
            try {
                Files.copy(input, copy, StandardCopyOption.REPLACE_EXISTING);
                int cleared = clearEncryptionBit(copy);
                if (cleared == 0) {
                    Files.deleteIfExists(copy);
                    throw first;
                }
                return new Opened(new ZipFile(copy.toFile()), copy, true);
            } catch (IOException | RuntimeException retry) {
                Files.deleteIfExists(copy);
                if (retry instanceof IOException io) {
                    // The copy did not help: report the archive's own failure.
                    first.addSuppressed(io);
                }
                throw first;
            }
        }
    }

    /** Whether this is ZipFile's complaint about the encryption bit, not real damage. */
    private static boolean looksLikeFakeEncryption(IOException e) {
        String message = e.getMessage();
        return message != null && message.toLowerCase(java.util.Locale.ROOT).contains("encrypted");
    }

    private static final int LOCAL_HEADER = 0x04034b50;
    private static final int CENTRAL_HEADER = 0x02014b50;

    /**
     * Clear bit 0 of the general-purpose flags in every header of {@code file}.
     *
     * <p>The flags sit 6 bytes into a local file header and 8 into a central
     * directory header. Signatures are scanned for rather than followed from the
     * end-of-central-directory record, because an archive built to break readers
     * often has a deliberately wrong offset there.
     *
     * @return how many headers were changed
     */
    private static int clearEncryptionBit(Path file) throws IOException {
        byte[] data = Files.readAllBytes(file);
        int changed = 0;
        for (int i = 0; i + 4 <= data.length; i++) {
            int signature = readIntLE(data, i);
            int flagsAt;
            if (signature == LOCAL_HEADER) {
                flagsAt = i + 6;
            } else if (signature == CENTRAL_HEADER) {
                flagsAt = i + 8;
            } else {
                continue;
            }
            if (flagsAt + 2 > data.length) {
                continue;
            }
            if ((data[flagsAt] & 0x01) != 0) {
                data[flagsAt] = (byte) (data[flagsAt] & ~0x01);
                changed++;
            }
        }
        if (changed > 0) {
            Files.write(file, data);
        }
        return changed;
    }

    private static int readIntLE(byte[] data, int at) {
        return (data[at] & 0xFF)
                | ((data[at + 1] & 0xFF) << 8)
                | ((data[at + 2] & 0xFF) << 16)
                | ((data[at + 3] & 0xFF) << 24);
    }
}
