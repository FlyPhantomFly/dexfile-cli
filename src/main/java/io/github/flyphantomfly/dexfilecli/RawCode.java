package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexOffsets;
import com.v7878.dex.DexVersion;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;

import static io.github.flyphantomfly.dexfilecli.DexHeader.*;

/**
 * The class_data items of a dex, walked in its raw bytes.
 *
 * <p>The library's model cannot hold a concrete method without code: one such
 * method and its whole class refuses to read ("Implementation is null"). That
 * is exactly what a packer that extracts method bodies leaves behind, so
 * coverage and recover look at the bytes before any model is built.
 */
final class RawCode {

    static final int ACC_NATIVE = 0x100;
    static final int ACC_ABSTRACT = 0x400;

    private static final int CLASS_DEF_SIZE = DexOffsets.CLASS_DEF_SIZE;
    private static final int CLASS_DATA_OFF = 24;
    /** Fields and methods are named by 16-bit ids, so no class declares more of either. */
    private static final int MAX_IDS = 1 << 16;

    private RawCode() {
    }

    enum State {
        NATIVE, ABSTRACT,
        /** a code item that is structurally whole */
        PRESENT,
        /** code_off is 0 */
        MISSING,
        /** a code item with no instructions, or only zeros: no real method is like that, it could not end */
        ZEROED,
        /** code_off names something that is not a code item */
        MALFORMED;

        /** A method that should have code and has none to run. */
        boolean lacksCode() {
            return this == MISSING || this == ZEROED || this == MALFORMED;
        }
    }

    record Method(int index, int flags, int codeOff, State state) {
    }

    /**
     * One class_def. *fields* is the raw run of encoded fields, copied as it
     * is; *error* says why the class_data does not read, or is null.
     */
    record Klass(int def, int typeIndex, int staticFields, int instanceFields, byte[] fields,
                 List<Method> direct, List<Method> virtual, String error) {
        List<Method> methods() {
            List<Method> out = new ArrayList<>(direct);
            out.addAll(virtual);
            return out;
        }
    }

    /** cdex packs code items differently and the milestones have no class_data at all. */
    static boolean supports(DexVersion version) {
        return !version.isCompact() && !version.isMilestone();
    }

    static final class Cursor {
        final byte[] data;
        int at;

        Cursor(byte[] data, int at) {
            this.data = data;
            this.at = at;
        }

        int uleb() {
            int out = 0;
            for (int shift = 0; shift < 35; shift += 7) {
                byte b = data[at++];
                out |= (b & 0x7F) << shift;
                if (b >= 0) {
                    return out;
                }
            }
            throw new IndexOutOfBoundsException("a uleb128 longer than 5 bytes");
        }
    }

    /** Every class of the dex whose header is at *header*; offsets count from the start of *data*. */
    static List<Klass> walk(byte[] data, int header) {
        long count = u32(data, header + DexOffsets.CLASS_COUNT_OFFSET);
        long start = u32(data, header + DexOffsets.CLASS_START_OFFSET);
        if (start + count * CLASS_DEF_SIZE > data.length) {
            throw new DexIO.InvalidDexFile("class_defs (" + count + " at 0x" + Long.toHexString(start)
                    + ") run past the end of the file");
        }
        List<Klass> out = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            out.add(readClass(data, (int) start + i * CLASS_DEF_SIZE));
        }
        return out;
    }

    private static Klass readClass(byte[] data, int def) {
        int type = s32(data, def);
        long off = u32(data, def + CLASS_DATA_OFF);
        if (off == 0) {
            return new Klass(def, type, 0, 0, new byte[0], List.of(), List.of(), null);
        }
        try {
            Cursor in = new Cursor(data, Math.toIntExact(off));
            int statics = in.uleb();
            int instances = in.uleb();
            int directs = in.uleb();
            int virtuals = in.uleb();
            for (int count : new int[]{statics, instances, directs, virtuals}) {
                if (count < 0 || count > MAX_IDS) {
                    throw new IndexOutOfBoundsException(count + " members"); // not a class_data item
                }
            }
            int from = in.at;
            for (int i = 0; i < statics + instances; i++) {
                in.uleb();
                in.uleb();
            }
            byte[] fields = java.util.Arrays.copyOfRange(data, from, in.at);
            return new Klass(def, type, statics, instances, fields, methods(in, directs), methods(in, virtuals), null);
        } catch (IndexOutOfBoundsException | ArithmeticException e) {
            return new Klass(def, type, 0, 0, new byte[0], List.of(), List.of(),
                    "class_data at 0x" + Long.toHexString(off) + " does not read");
        }
    }

    private static List<Method> methods(Cursor in, int count) {
        List<Method> out = new ArrayList<>();
        int index = 0;
        for (int i = 0; i < count; i++) {
            index += in.uleb();
            int flags = in.uleb();
            int code = in.uleb();
            out.add(new Method(index, flags, code, state(in.data, flags, code)));
        }
        return out;
    }

    private static State state(byte[] data, int flags, int code) {
        if ((flags & ACC_NATIVE) != 0) {
            return State.NATIVE;
        }
        if ((flags & ACC_ABSTRACT) != 0) {
            return State.ABSTRACT;
        }
        if (code == 0) {
            return State.MISSING;
        }
        try {
            return codeState(data, code);
        } catch (IndexOutOfBoundsException e) {
            return State.MALFORMED; // it runs past the end of the file
        }
    }

    private static State codeState(byte[] data, int off) {
        if (off < 0 || (off & 3) != 0) {
            return State.MALFORMED;
        }
        int registers = u16(data, off);
        int ins = u16(data, off + 2);
        int outs = u16(data, off + 4);
        int tries = u16(data, off + 6);
        long debug = u32(data, off + 8);
        long units = u32(data, off + 12);
        long end = off + 16L + units * 2;
        // the limits ART's own dex verifier puts on a code item
        if (ins > registers || outs > 5 && outs > registers || debug >= data.length
                || end > data.length) {
            return State.MALFORMED;
        }
        if (units == 0) {
            return tries == 0 ? State.ZEROED : State.MALFORMED; // try blocks over nothing do not read
        }
        if (tries > 0) {
            int handlers = (int) (end + 3 & ~3L) + tries * DexOffsets.TRY_ITEM_SIZE;
            if (handlers >= data.length) {
                return State.MALFORMED;
            }
            if (!handlers(new Cursor(data, handlers))) {
                return State.MALFORMED;
            }
        }
        for (int i = off + 16; i < end; i++) {
            if (data[i] != 0) {
                return State.PRESENT;
            }
        }
        return State.ZEROED;
    }

    /**
     * Reads the catch handler lists of a code item, each a signed count, that
     * many type/address pairs, and a catch-all address when the count is zero
     * or negative. False when there are none, or more than there can be.
     */
    static boolean handlers(Cursor in) {
        long lists = in.uleb() & 0xFFFFFFFFL;
        if (lists == 0 || lists > MAX_IDS) {
            return false;
        }
        for (long i = 0; i < lists; i++) {
            int start = in.at;
            int raw = in.uleb();
            int bits = 7 * (in.at - start);
            int size = bits >= 32 ? raw : raw << 32 - bits >> 32 - bits;
            for (long k = 0; k < Math.abs((long) size); k++) {
                in.uleb();
                in.uleb();
            }
            if (size <= 0) {
                in.uleb();
            }
        }
        return true;
    }

    /** Whether the library's model can be built from these classes as they are. */
    private static boolean readable(Klass cls) {
        return cls.methods().stream().noneMatch(m -> m.state() == State.MISSING || m.state() == State.MALFORMED);
    }

    /**
     * A copy of a flat dex the library can read: each method whose code is
     * missing or malformed points at one placeholder body. Only for reading;
     * the caller must never let a placeholder reach its output.
     */
    static byte[] withPlaceholders(byte[] data, List<Klass> classes) {
        if (classes.stream().allMatch(RawCode::readable)) {
            return data;
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(data.length + 1024);
        out.writeBytes(data);
        while (out.size() % 4 != 0) {
            out.write(0);
        }
        int placeholder = out.size();
        // enough registers for any parameter list, no ins or outs, one return-void
        out.writeBytes(new byte[]{(byte) 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0x0E, 0});
        List<int[]> moved = new ArrayList<>();
        for (Klass cls : classes) {
            if (readable(cls)) {
                continue;
            }
            moved.add(new int[]{cls.def() + CLASS_DATA_OFF, out.size()});
            uleb(out, cls.staticFields());
            uleb(out, cls.instanceFields());
            uleb(out, cls.direct().size());
            uleb(out, cls.virtual().size());
            out.writeBytes(cls.fields());
            for (List<Method> run : List.of(cls.direct(), cls.virtual())) {
                int last = 0;
                for (Method m : run) {
                    uleb(out, m.index() - last);
                    last = m.index();
                    uleb(out, m.flags());
                    uleb(out, m.state() == State.MISSING || m.state() == State.MALFORMED
                            ? placeholder : m.codeOff());
                }
            }
        }
        byte[] copy = out.toByteArray();
        moved.forEach(m -> put32(copy, m[0], m[1]));
        put32(copy, FILE_SIZE, copy.length);
        return copy;
    }

    private static void uleb(ByteArrayOutputStream out, int value) {
        while ((value & ~0x7F) != 0) {
            out.write(value & 0x7F | 0x80);
            value >>>= 7;
        }
        out.write(value);
    }
}
