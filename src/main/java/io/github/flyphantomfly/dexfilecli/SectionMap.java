package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexOffsets;
import com.v7878.dex.DexVersion;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static com.v7878.dex.DexConstants.*;
import static io.github.flyphantomfly.dexfilecli.DexHeader.s32;
import static io.github.flyphantomfly.dexfilecli.DexHeader.u32;
import static io.github.flyphantomfly.dexfilecli.DexHeader.u16;

/**
 * The section map (map_list) of a dex, checked against its raw bytes.
 *
 * <p>ART walks every section the map lists before it loads a dex, and refuses
 * the file when a section does not hold the items the map says, or when an
 * offset names an item no section lists. The library finds its data through
 * the header and the id tables, so it reads such a file without a word. The
 * rules here are those of ART's DexFileVerifier (CheckMap, CheckIntraSection
 * and the CheckOffsetToTypeMap calls), as of Android 16.
 */
final class SectionMap {

    /** One section: *aligned* is the alignment of its items, *size* their size or 0 when each must be read. */
    private record Kind(String name, int aligned, int size, int countOffset) {
    }

    private static final Map<Integer, Kind> KINDS = Map.ofEntries(
            Map.entry(TYPE_HEADER_ITEM, new Kind("header", 1, 0, -1)),
            Map.entry(TYPE_STRING_ID_ITEM, new Kind("string_ids", 4, DexOffsets.STRING_ID_SIZE, DexOffsets.STRING_COUNT_OFFSET)),
            Map.entry(TYPE_TYPE_ID_ITEM, new Kind("type_ids", 4, DexOffsets.TYPE_ID_SIZE, DexOffsets.TYPE_COUNT_OFFSET)),
            Map.entry(TYPE_PROTO_ID_ITEM, new Kind("proto_ids", 4, DexOffsets.PROTO_ID_SIZE, DexOffsets.PROTO_COUNT_OFFSET)),
            Map.entry(TYPE_FIELD_ID_ITEM, new Kind("field_ids", 4, DexOffsets.FIELD_ID_SIZE, DexOffsets.FIELD_COUNT_OFFSET)),
            Map.entry(TYPE_METHOD_ID_ITEM, new Kind("method_ids", 4, DexOffsets.METHOD_ID_SIZE, DexOffsets.METHOD_COUNT_OFFSET)),
            Map.entry(TYPE_CLASS_DEF_ITEM, new Kind("class_defs", 4, DexOffsets.CLASS_DEF_SIZE, DexOffsets.CLASS_COUNT_OFFSET)),
            Map.entry(TYPE_CALL_SITE_ID_ITEM, new Kind("call_site_ids", 4, DexOffsets.CALL_SITE_ID_SIZE, -1)),
            Map.entry(TYPE_METHOD_HANDLE_ITEM, new Kind("method_handles", 4, DexOffsets.METHOD_HANDLE_ID_SIZE, -1)),
            Map.entry(TYPE_MAP_LIST, new Kind("map_list", 4, 0, -1)),
            Map.entry(TYPE_TYPE_LIST, new Kind("type_list", 4, 0, -1)),
            Map.entry(TYPE_ANNOTATION_SET_REF_LIST, new Kind("annotation_set_ref_list", 4, 0, -1)),
            Map.entry(TYPE_ANNOTATION_SET_ITEM, new Kind("annotation_set", 4, 0, -1)),
            Map.entry(TYPE_CLASS_DATA_ITEM, new Kind("class_data", 1, 0, -1)),
            Map.entry(TYPE_CODE_ITEM, new Kind("code_item", 4, 0, -1)),
            Map.entry(TYPE_STRING_DATA_ITEM, new Kind("string_data", 1, 0, -1)),
            Map.entry(TYPE_DEBUG_INFO_ITEM, new Kind("debug_info", 1, 0, -1)),
            Map.entry(TYPE_ANNOTATION_ITEM, new Kind("annotation", 1, 0, -1)),
            Map.entry(TYPE_ENCODED_ARRAY_ITEM, new Kind("encoded_array", 1, 0, -1)),
            Map.entry(TYPE_ANNOTATIONS_DIRECTORY_ITEM, new Kind("annotations_directory", 4, 0, -1)),
            Map.entry(TYPE_HIDDENAPI_CLASS_DATA_ITEM, new Kind("hiddenapi_class_data", 4, 0, -1)));

    /** Annotation values nest; nothing real comes near this, and a hostile file must not exhaust the stack. */
    private static final int MAX_DEPTH = 500;

    private record Entry(int type, long count, long offset) {
    }

    private final byte[] data; // cut to the dex (or container) every offset counts from
    private final int header;
    private final boolean container;
    private final List<Object> issues = new ArrayList<>();
    /** Where the items of each data section start, in order. */
    private final Map<Integer, int[]> starts = new LinkedHashMap<>();
    /** Offsets that name no listed item, by where they come from: how many, and the first. */
    private final Map<String, long[]> strays = new LinkedHashMap<>();
    /** The second walk looks each offset up; the first only finds the items. */
    private boolean lookUp;

    private SectionMap(byte[] data, int header, boolean container) {
        this.data = data;
        this.header = header;
        this.container = container;
    }

    /** cdex keeps its data in a section other dexes share, and the milestones have no map. */
    static boolean supports(DexVersion version) {
        return RawCode.supports(version);
    }

    /** What is wrong with the map of the dex whose header is at *header*, one row each. */
    static List<Object> check(byte[] data, int header, DexVersion version) {
        boolean container = version.isDexContainer();
        // the offsets of a container count from its start, those of any other dex from its own header
        int base = container ? header - s32(data, header + DexOffsets.HEADER_OFF_OFFSET) : header;
        if (base < 0 || base > header) {
            return List.of(row("header", "the header's own offset does not lead back to the start of the container"));
        }
        long size = u32(data, header + (container ? DexOffsets.CONTAINER_SIZE_OFFSET : DexOffsets.FILE_SIZE_OFFSET));
        int end = size > header - base && size <= data.length - base ? base + (int) size : data.length;
        byte[] own = base == 0 && end == data.length ? data : Arrays.copyOfRange(data, base, end);
        SectionMap map = new SectionMap(own, header - base, container);
        map.check();
        return map.issues;
    }

    private static Map<String, Object> row(String section, String message) {
        return Json.obj("severity", "error", "kind", "bad_map", "section", section, "message", message);
    }

    private void issue(String section, String message) {
        issues.add(row(section, message));
    }

    private static String hex(long value) {
        return "0x" + Long.toHexString(value);
    }

    private long head(int field) {
        return u32(data, header + field);
    }

    private void check() {
        long at = head(DexOffsets.MAP_OFFSET);
        if (at == 0) {
            issue("map_list", "the header names no section map (map_off is 0)");
            return;
        }
        if ((at & 3) != 0 || at + 4 > data.length
                || at + 4 + u32(data, (int) at) * DexOffsets.MAP_ITEM_SIZE > data.length) {
            issue("map_list", "map_off " + hex(at) + " does not name a section map");
            return;
        }
        List<Entry> entries = new ArrayList<>();
        for (int i = 0, p = (int) at + 4; i < u32(data, (int) at); i++, p += DexOffsets.MAP_ITEM_SIZE) {
            entries.add(new Entry(u16(data, p), u32(data, p + 4), u32(data, p + 8)));
        }
        if (listed(entries)) {
            walk(entries, true);
            lookUp = true;
            walk(entries, false);
            strays.forEach((from, n) -> issue(from.substring(from.indexOf('>') + 1), n[0] + " offset(s) in "
                    + from.substring(0, from.indexOf('>')) + " name an item the map does not list, the first "
                    + hex(n[1])));
        }
    }

    /** The list itself: known sections, each once, in order, none missing. False when it cannot be walked. */
    private boolean listed(List<Entry> entries) {
        boolean walkable = true;
        Map<Integer, Entry> byType = new LinkedHashMap<>();
        Entry last = null;
        for (Entry e : entries) {
            Kind kind = KINDS.get(e.type());
            if (kind == null) {
                issue(hex(e.type()), "the map lists an unknown section type");
                walkable = false;
                continue;
            }
            if (byType.putIfAbsent(e.type(), e) != null) {
                issue(kind.name(), "the map lists the section more than once");
                walkable = false;
            }
            if (last != null && e.offset() <= last.offset()) {
                issue(kind.name(), "the map is out of order: " + hex(e.offset()) + " comes after " + hex(last.offset()));
                walkable = false;
            }
            if (e.offset() >= data.length) {
                issue(kind.name(), "the section starts at " + hex(e.offset()) + ", past the end of the file");
                walkable = false;
            } else if (e.offset() % kind.aligned() != 0) {
                issue(kind.name(), "the section starts at " + hex(e.offset()) + ", which is not aligned to 4 bytes");
                walkable = false;
            }
            last = e;
        }
        KINDS.forEach((type, kind) -> {
            if (kind.countOffset() < 0) {
                return;
            }
            long count = head(kind.countOffset());
            long offset = head(kind.countOffset() + 4);
            Entry e = byType.get(type);
            if (e == null ? count != 0 || offset != 0 : e.count() != count || e.offset() != offset) {
                issue(kind.name(), "the header has " + count + " at " + hex(offset) + ", the map "
                        + (e == null ? "does not list them" : "has " + e.count() + " at " + hex(e.offset())));
            }
        });
        for (int type : new int[]{TYPE_HEADER_ITEM, TYPE_MAP_LIST}) {
            Entry e = byType.get(type);
            long offset = type == TYPE_HEADER_ITEM ? header : head(DexOffsets.MAP_OFFSET);
            if (e == null || e.count() != 1 || e.offset() != offset) {
                issue(KINDS.get(type).name(), e == null ? "the map does not list it"
                        : "the map has " + e.count() + " at " + hex(e.offset()) + ", it is at " + hex(offset));
            }
        }
        return walkable;
    }

    /** Reads every item of every section, as ART does: the count and the bytes have to agree. */
    private void walk(List<Entry> entries, boolean report) {
        RawCode.Cursor in = new RawCode.Cursor(data, header);
        for (int i = 0; i < entries.size(); i++) {
            Entry e = entries.get(i);
            Kind kind = KINDS.get(e.type());
            int before = in.at;
            if (report && i == 0 && in.at > e.offset()) {
                // a later part of a 041 container: ART walks its sections from its own header, as this does
                issue(kind.name(), "the section starts at " + hex(e.offset()) + ", before the dex's header at "
                        + hex(in.at));
            } else if (report && in.at > e.offset()) {
                issue(kind.name(), "the section starts at " + hex(e.offset()) + ", inside the "
                        + KINDS.get(entries.get(i - 1).type()).name() + " section, which ends at " + hex(in.at));
            } else if (report && i > 0 && !padding(in.at, (int) e.offset())) {
                issue(KINDS.get(entries.get(i - 1).type()).name(), "the " + entries.get(i - 1).count()
                        + " item(s) the map lists end at " + hex(in.at) + ", but there is more before the "
                        + kind.name() + " section at " + hex(e.offset()));
            }
            in.at = (int) e.offset();
            boolean items = kind.size() == 0 && e.type() != TYPE_HEADER_ITEM && e.type() != TYPE_MAP_LIST;
            int[] found = new int[64];
            int n = 0;
            try {
                for (long k = 0; k < e.count(); k++) {
                    int start = in.at + kind.aligned() - 1 & -kind.aligned();
                    if (report && !padding(in.at, start)) {
                        issue(kind.name(), "the padding before item " + k + " at " + hex(start) + " is not zero");
                    }
                    in.at = start;
                    item(e.type(), kind, in);
                    if (in.at > data.length) {
                        throw new IndexOutOfBoundsException(in.at);
                    }
                    if (items) {
                        found = n == found.length ? Arrays.copyOf(found, n * 2) : found;
                        found[n++] = start;
                    }
                }
                if (report && in.at == before) { // ART takes a section that moves nothing for an unknown one
                    issue(kind.name(), "the map lists the section with 0 items");
                }
                if (report && items && !container) {
                    long from = head(DexOffsets.DATA_START_OFFSET);
                    long to = from + head(DexOffsets.DATA_SIZE_OFFSET);
                    if (e.offset() < from || in.at > to) {
                        issue(kind.name(), "the section (" + hex(e.offset()) + " to " + hex(in.at)
                                + ") is not inside the header's data section (" + hex(from) + " to " + hex(to) + ")");
                    }
                }
            } catch (IndexOutOfBoundsException | ArithmeticException bad) {
                if (report) {
                    issue(kind.name(), "item " + n + " of " + e.count() + " does not read: the map lists more items "
                            + "than there are, or the section is damaged");
                }
                // nothing after this item is known: do not judge the gap to the next section by it
                in.at = i + 1 < entries.size() ? (int) entries.get(i + 1).offset() : data.length;
            }
            if (items && report) {
                starts.put(e.type(), Arrays.copyOf(found, n));
            }
        }
    }

    /** A 041 container may have another part's data between two sections; ART asks for zeros only before that. */
    private boolean padding(int from, int to) {
        if (!container) {
            for (int i = from; i < to; i++) {
                if (data[i] != 0) {
                    return false;
                }
            }
        }
        return true;
    }

    private void ref(int type, long offset, String from) {
        if (lookUp && offset != 0) {
            must(type, offset, from);
        }
    }

    /** An offset that may not be 0 either. */
    private void must(int type, long offset, String from) {
        if (!lookUp) {
            return;
        }
        int[] known = starts.get(type);
        if (known == null || offset > data.length || Arrays.binarySearch(known, (int) offset) < 0) {
            strays.computeIfAbsent(from + ">" + KINDS.get(type).name(), k -> new long[]{0, offset})[0]++;
        }
    }

    private long next(RawCode.Cursor in) {
        long value = u32(data, in.at);
        in.at += 4;
        return value;
    }

    private void skip(RawCode.Cursor in, long bytes) {
        if (bytes > data.length - in.at) {
            throw new IndexOutOfBoundsException(bytes + " bytes at " + in.at);
        }
        in.at += (int) bytes;
    }

    private void item(int type, Kind kind, RawCode.Cursor in) {
        int at = in.at;
        if (kind.size() > 0) {
            skip(in, kind.size());
        }
        switch (type) {
            case TYPE_HEADER_ITEM -> skip(in, head(DexOffsets.HEADER_SIZE_OFFSET));
            case TYPE_MAP_LIST -> skip(in, next(in) * DexOffsets.MAP_ITEM_SIZE);
            case TYPE_STRING_ID_ITEM -> must(TYPE_STRING_DATA_ITEM, u32(data, at), "string_ids");
            case TYPE_PROTO_ID_ITEM -> ref(TYPE_TYPE_LIST, u32(data, at + 8), "proto_ids");
            case TYPE_CALL_SITE_ID_ITEM -> must(TYPE_ENCODED_ARRAY_ITEM, u32(data, at), "call_site_ids");
            case TYPE_CLASS_DEF_ITEM -> {
                ref(TYPE_TYPE_LIST, u32(data, at + 12), "class_defs");
                ref(TYPE_ANNOTATIONS_DIRECTORY_ITEM, u32(data, at + 20), "class_defs");
                ref(TYPE_CLASS_DATA_ITEM, u32(data, at + 24), "class_defs");
                ref(TYPE_ENCODED_ARRAY_ITEM, u32(data, at + 28), "class_defs");
            }
            case TYPE_TYPE_LIST -> skip(in, next(in) * 2);
            case TYPE_ANNOTATION_SET_REF_LIST -> {
                for (long n = next(in); n > 0; n--) {
                    ref(TYPE_ANNOTATION_SET_ITEM, next(in), "annotation_set_ref_list");
                }
            }
            case TYPE_ANNOTATION_SET_ITEM -> {
                for (long n = next(in); n > 0; n--) {
                    must(TYPE_ANNOTATION_ITEM, next(in), "annotation_set");
                }
            }
            case TYPE_CLASS_DATA_ITEM -> {
                // the four counts come first: static and instance fields, direct and virtual methods
                long fields = (in.uleb() & 0xFFFFFFFFL) + (in.uleb() & 0xFFFFFFFFL);
                long methods = (in.uleb() & 0xFFFFFFFFL) + (in.uleb() & 0xFFFFFFFFL);
                for (; fields > 0; fields--) {
                    in.uleb();
                    in.uleb();
                }
                for (; methods > 0; methods--) {
                    in.uleb();
                    in.uleb();
                    ref(TYPE_CODE_ITEM, in.uleb() & 0xFFFFFFFFL, "class_data");
                }
            }
            case TYPE_CODE_ITEM -> {
                int tries = u16(data, at + 6);
                skip(in, 16 + u32(data, at + 12) * 2);
                if (tries > 0) {
                    in.at = in.at + 3 & ~3;
                    skip(in, tries * (long) DexOffsets.TRY_ITEM_SIZE);
                    if (!RawCode.handlers(in)) {
                        throw new IndexOutOfBoundsException("no catch handlers");
                    }
                }
            }
            case TYPE_STRING_DATA_ITEM -> {
                in.uleb();
                while (data[in.at++] != 0) {
                    // MUTF-8 has no zero byte but the one that ends it
                }
            }
            case TYPE_DEBUG_INFO_ITEM -> debugInfo(in);
            case TYPE_ANNOTATION_ITEM -> {
                in.at++; // visibility
                annotation(in, 0);
            }
            case TYPE_ENCODED_ARRAY_ITEM -> array(in, 0);
            case TYPE_ANNOTATIONS_DIRECTORY_ITEM -> {
                ref(TYPE_ANNOTATION_SET_ITEM, next(in), "annotations_directory");
                long members = next(in) + next(in); // fields and methods
                long parameters = next(in);
                for (long n = members + parameters; n > 0; n--) {
                    in.at += 4;
                    must(n > parameters ? TYPE_ANNOTATION_SET_ITEM : TYPE_ANNOTATION_SET_REF_LIST, next(in),
                            "annotations_directory");
                }
            }
            case TYPE_HIDDENAPI_CLASS_DATA_ITEM -> {
                long size = u32(data, at);
                if (size < 4 + head(DexOffsets.CLASS_COUNT_OFFSET) * 4) {
                    throw new IndexOutOfBoundsException("too short for its class table");
                }
                skip(in, size);
            }
            default -> {
                // type, field and method ids and method handles hold no offsets
            }
        }
    }

    private static void debugInfo(RawCode.Cursor in) {
        in.uleb(); // line_start
        for (long n = in.uleb() & 0xFFFFFFFFL; n > 0; n--) {
            in.uleb();
        }
        while (true) {
            int operands = switch (in.data[in.at++]) {
                case 0 -> -1; // end_sequence
                case 1, 2, 5, 6, 9 -> 1; // advance_pc, advance_line, end_local, restart_local, set_file
                case 3 -> 3; // start_local
                case 4 -> 4; // start_local_extended
                default -> 0;
            };
            if (operands < 0) {
                return;
            }
            for (; operands > 0; operands--) {
                in.uleb();
            }
        }
    }

    private void array(RawCode.Cursor in, int depth) {
        for (long n = in.uleb() & 0xFFFFFFFFL; n > 0; n--) {
            value(in, depth + 1);
        }
    }

    private void annotation(RawCode.Cursor in, int depth) {
        in.uleb(); // type
        for (long n = in.uleb() & 0xFFFFFFFFL; n > 0; n--) {
            in.uleb(); // name
            value(in, depth + 1);
        }
    }

    private void value(RawCode.Cursor in, int depth) {
        int head = data[in.at++] & 0xFF;
        if (depth > MAX_DEPTH) {
            throw new IndexOutOfBoundsException("values nested " + depth + " deep");
        }
        switch (head & 0x1F) {
            case 0x00, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B ->
                    skip(in, (head >> 5) + 1);
            case 0x1C -> array(in, depth);
            case 0x1D -> annotation(in, depth);
            case 0x1E, 0x1F -> {
                // null and boolean keep their value in the head byte
            }
            default -> throw new IndexOutOfBoundsException("no such value type " + hex(head & 0x1F));
        }
    }
}
