package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexVersion;

/**
 * The names the dex format allows (its SimpleName and MemberName), as a
 * rename's new name or retarget-invoke's to_class. ART refuses to open a dex
 * with a name outside them, and runs a method renamed to {@code <clinit>} as
 * the class initializer.
 */
final class DexNames {
    private DexNames() {
    }

    /** Why *name* cannot be a method's new name in a dex written as *version*, or null if it can. */
    static String forMethod(String name, DexVersion version) {
        if (angled(name)) {
            return "is in angle brackets, which are kept for constructors and class initializers";
        }
        return simple(name, version);
    }

    /** As forMethod, for a field: the format, and ART, also take a field name in angle brackets. */
    static String forField(String name, DexVersion version) {
        return simple(angled(name) ? name.substring(1, name.length() - 1) : name, version);
    }

    /** As forMethod, for a class: simple names joined by '.' or '/'. */
    static String forClass(String name, DexVersion version) {
        if (name.isEmpty()) {
            return "is empty";
        }
        for (String part : name.split("[./]", -1)) {
            if (part.isEmpty()) {
                return "has an empty package or class name part";
            }
            String problem = simple(part, version);
            if (problem != null) {
                return problem;
            }
        }
        return null;
    }

    private static boolean angled(String name) {
        return name.length() > 2 && name.startsWith("<") && name.endsWith(">");
    }

    private static String simple(String name, DexVersion version) {
        if (name.isEmpty()) {
            return "is empty";
        }
        // 040 and later: DexFile orders the versions by the first API that reads them
        boolean spaces = version.getMinApi() >= DexVersion.DEX040.getMinApi();
        for (int c : name.codePoints().toArray()) {
            if (space(c) ? !spaces : !allowed(c)) {
                return "has " + show(c) + (space(c)
                        ? ", which a dex name may have only from version 040 on (the output is " + version + ")"
                        : ", which no dex name may have");
            }
        }
        return null;
    }

    /** The format's SimpleNameChar, less the spaces version 040 added. A lone surrogate is none of them. */
    private static boolean allowed(int c) {
        return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
                || c == '$' || c == '-' || c == '_'
                || c >= 0x00a1 && c <= 0x1fff || c >= 0x2010 && c <= 0x2027
                || c >= 0x2030 && c <= 0xd7ff || c >= 0xe000 && c <= 0xffef
                || c >= 0x10000 && c <= 0x10ffff;
    }

    /** The spaces (Unicode Zs) the format allows from version 040 on. */
    private static boolean space(int c) {
        return c == ' ' || c == 0x00a0 || c >= 0x2000 && c <= 0x200a || c == 0x202f;
    }

    private static String show(int c) {
        return c == ' ' ? "a space" : c > ' ' && c < 0x7f ? "'" + (char) c + "'" : String.format("U+%04X", c);
    }
}
