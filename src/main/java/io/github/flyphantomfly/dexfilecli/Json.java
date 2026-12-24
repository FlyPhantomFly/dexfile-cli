package io.github.flyphantomfly.dexfilecli;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal JSON support: a generic encoder for Map/List/String/Number/Boolean/null
 * and a recursive-descent parser. No third-party dependency — the fat jar
 * stays lean. The parser is deliberately pragmatic rather than RFC-8259
 * strict: it accepts raw control characters inside strings, leading zeros
 * and stray '+' signs in numbers, and it caps nesting depth (C5). Nothing
 * this CLI reads or emits depends on the difference; a strict mode would be
 * a behavior change, not a bug fix.
 */
public final class Json {

    private Json() {
    }

    // ── encoding ──────────────────────────────────────────────────────────

    public static String encode(Object value) {
        StringBuilder sb = new StringBuilder();
        encode(value, sb);
        return sb.toString();
    }

    private static void encode(Object value, StringBuilder sb) {
        if (value == null) {
            sb.append("null");
        } else if (value instanceof String s) {
            encodeString(s, sb);
        } else if (value instanceof Boolean || value instanceof Integer
                || value instanceof Long || value instanceof Short || value instanceof Byte) {
            sb.append(value);
        } else if (value instanceof Double d) {
            if (d.isNaN() || d.isInfinite()) {
                sb.append("null");
            } else {
                sb.append(d);
            }
        } else if (value instanceof Float f) {
            encode(f.doubleValue(), sb);
        } else if (value instanceof Map<?, ?> map) {
            sb.append('{');
            boolean first = true;
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                encodeString(String.valueOf(e.getKey()), sb);
                sb.append(':');
                encode(e.getValue(), sb);
            }
            sb.append('}');
        } else if (value instanceof Iterable<?> it) {
            sb.append('[');
            boolean first = true;
            for (Object item : it) {
                if (!first) {
                    sb.append(',');
                }
                first = false;
                encode(item, sb);
            }
            sb.append(']');
        } else {
            encodeString(String.valueOf(value), sb);
        }
    }

    private static void encodeString(String s, StringBuilder sb) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    // An unpaired surrogate is not encodable as UTF-8: appended
                    // raw it reaches the writer and is replaced by '?', so two
                    // different strings printed the same and the output could
                    // not be fed back to replace-const-string. A dex string is
                    // MUTF-8 and may hold one, so escape it instead.
                    if (c < 0x20 || isUnpairedSurrogate(s, i, c)) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        sb.append('"');
    }

    /** Whether the char at {@code i} is a surrogate with no partner beside it. */
    private static boolean isUnpairedSurrogate(String s, int i, char c) {
        if (Character.isHighSurrogate(c)) {
            return i + 1 >= s.length() || !Character.isLowSurrogate(s.charAt(i + 1));
        }
        if (Character.isLowSurrogate(c)) {
            return i == 0 || !Character.isHighSurrogate(s.charAt(i - 1));
        }
        return false;
    }

    /** Convenience: ordered object builder. */
    public static Map<String, Object> obj(Object... kv) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i + 1 < kv.length; i += 2) {
            map.put((String) kv[i], kv[i + 1]);
        }
        return map;
    }

    // ── parsing ───────────────────────────────────────────────────────────

    /**
     * C5: nesting cap — a 200k-deep "nested array" input used to recurse
     * until StackOverflowError escaped the CLI's catch(Exception) and died
     * with NO JSON on stdout at all (reproduced: rc=1, empty output). The
     * parser now fails fast with a plain error. Like any other parse failure
     * in an ops file or --args-file, the CLI reports it as a usage error (exit 2).
     */
    private static final int MAX_NESTING_DEPTH = 512;

    public static Object parse(String text) {
        Parser p = new Parser(text);
        Object value = p.parseValue(0);
        p.skipWs();
        if (!p.atEnd()) {
            throw p.fail("trailing content after JSON value");
        }
        return value;
    }

    @SuppressWarnings("unchecked")
    public static Map<String, Object> parseObject(String text) {
        Object v = parse(text);
        if (!(v instanceof Map)) {
            throw new IllegalArgumentException("expected a JSON object");
        }
        return (Map<String, Object>) v;
    }

    private static final class Parser {
        private final String text;
        private int pos;

        Parser(String text) {
            this.text = text;
        }

        boolean atEnd() {
            return pos >= text.length();
        }

        RuntimeException fail(String message) {
            return new IllegalArgumentException("JSON error at offset " + pos + ": " + message);
        }

        void skipWs() {
            while (pos < text.length()) {
                char c = text.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        Object parseValue(int depth) {
            if (depth > MAX_NESTING_DEPTH) {
                throw fail("JSON nesting too deep (limit " + MAX_NESTING_DEPTH + ")");
            }
            skipWs();
            if (atEnd()) {
                throw fail("unexpected end of input");
            }
            char c = text.charAt(pos);
            return switch (c) {
                case '{' -> parseObj(depth);
                case '[' -> parseArr(depth);
                case '"' -> parseString();
                case 't' -> parseLiteral("true", Boolean.TRUE);
                case 'f' -> parseLiteral("false", Boolean.FALSE);
                case 'n' -> parseLiteral("null", null);
                default -> parseNumber();
            };
        }

        private Object parseLiteral(String literal, Object value) {
            if (!text.startsWith(literal, pos)) {
                throw fail("invalid literal");
            }
            pos += literal.length();
            return value;
        }

        private Map<String, Object> parseObj(int depth) {
            pos++; // {
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (peek() == '}') {
                pos++;
                return map;
            }
            while (true) {
                skipWs();
                if (peek() != '"') {
                    throw fail("expected object key");
                }
                String key = parseString();
                skipWs();
                if (peek() != ':') {
                    throw fail("expected ':'");
                }
                pos++;
                map.put(key, parseValue(depth + 1));
                skipWs();
                char c = peek();
                if (c == ',') {
                    pos++;
                } else if (c == '}') {
                    pos++;
                    return map;
                } else {
                    throw fail("expected ',' or '}'");
                }
            }
        }

        private List<Object> parseArr(int depth) {
            pos++; // [
            List<Object> list = new ArrayList<>();
            skipWs();
            if (peek() == ']') {
                pos++;
                return list;
            }
            while (true) {
                list.add(parseValue(depth + 1));
                skipWs();
                char c = peek();
                if (c == ',') {
                    pos++;
                } else if (c == ']') {
                    pos++;
                    return list;
                } else {
                    throw fail("expected ',' or ']'");
                }
            }
        }

        private String parseString() {
            if (peek() != '"') {
                throw fail("expected string");
            }
            pos++;
            StringBuilder sb = new StringBuilder();
            while (true) {
                if (atEnd()) {
                    throw fail("unterminated string");
                }
                char c = text.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (atEnd()) {
                        throw fail("unterminated escape (trailing backslash)");
                    }
                    char esc = text.charAt(pos++);
                    switch (esc) {
                        case '"' -> sb.append('"');
                        case '\\' -> sb.append('\\');
                        case '/' -> sb.append('/');
                        case 'n' -> sb.append('\n');
                        case 'r' -> sb.append('\r');
                        case 't' -> sb.append('\t');
                        case 'b' -> sb.append('\b');
                        case 'f' -> sb.append('\f');
                        case 'u' -> {
                            String hex = pos + 4 > text.length() ? "" : text.substring(pos, pos + 4);
                            // parseInt alone also took "+FFF" and leaked a NumberFormatException for "ZZZZ"
                            if (!hex.matches("[0-9a-fA-F]{4}")) {
                                throw fail("bad unicode escape");
                            }
                            sb.append((char) Integer.parseInt(hex, 16));
                            pos += 4;
                        }
                        default -> throw fail("bad escape '\\" + esc + "'");
                    }
                } else {
                    sb.append(c);
                }
            }
        }

        private Object parseNumber() {
            int start = pos;
            while (pos < text.length()) {
                char c = text.charAt(pos);
                if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E') {
                    pos++;
                } else {
                    break;
                }
            }
            if (pos == start) {
                throw fail("unexpected character '" + peek() + "'");
            }
            String num = text.substring(start, pos);
            if (num.indexOf('.') < 0 && num.indexOf('e') < 0 && num.indexOf('E') < 0) {
                try {
                    return Long.parseLong(num);
                } catch (NumberFormatException ignored) {
                    // fall through to Double
                }
            }
            return Double.parseDouble(num);
        }

        private char peek() {
            if (atEnd()) {
                throw fail("unexpected end of input");
            }
            return text.charAt(pos);
        }
    }
}
