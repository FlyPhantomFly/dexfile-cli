package io.github.flyphantomfly.dexfilecli;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

/**
 * C5: the JSON parser must fail with a plain error (reported as
 * kind=unexpected exit 1) instead of crashing with an escaped
 * StackOverflowError / StringIndexOutOfBounds. Reproduced before the fix:
 * a 200k-deep nested array died with NO JSON on stdout at all (rc=1,
 * empty output); a trailing backslash could index past the buffer.
 */
class JsonTest {

    @Test
    void deepNestingFailsFast() {
        String deep = "[".repeat(200_000) + "]".repeat(200_000);
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Json.parse(deep));
        assertTrue(String.valueOf(e.getMessage()).contains("nesting too deep"));
    }

    @Test
    void deepButWithinLimitStillParses() {
        Object v = assertDoesNotThrow(() -> Json.parse("[".repeat(400) + "]".repeat(400)));
        assertInstanceOf(java.util.List.class, v);
    }

    @Test
    void trailingBackslashFailsCleanly() {
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> Json.parse("\"abc\\"));
        assertTrue(String.valueOf(e.getMessage()).contains("JSON error"));
    }

    @Test
    void badHexEscapeFailsCleanly() {
        assertThrows(IllegalArgumentException.class, () -> Json.parse("\"\\uZZZZ\""));
    }

    /** Freezes the parser's current lenient grammar: raw control characters
     * inside strings are carried through, and +1 / 1.5e3 parse as numbers. */
    @Test
    void lenientGrammarIsStable() {
        assertEquals("a\tb", Json.parse("\"a\tb\""));
        assertEquals(1L, Json.parse("+1"));
        assertEquals(1500.0, (Double) Json.parse("1.5e3"), 1e-9);
        assertEquals(Boolean.TRUE, Json.parse("true"));
        assertNull(Json.parse("null"));
        assertEquals(java.util.List.of("x"), Json.parse("[\"x\"]"));
        // round trip: encode escapes the control characters back
        String encoded = Json.encode(java.util.Map.of("k", "a\tb"));
        assertTrue(encoded.contains("\\t"));
        assertEquals("a\tb", ((java.util.Map<?, ?>) Json.parse(
                new String(encoded.getBytes(StandardCharsets.UTF_8), StandardCharsets.UTF_8))).get("k"));
    }
}
