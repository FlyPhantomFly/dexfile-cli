package io.github.flyphantomfly.dexfilecli;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/**
 * M4 (round 9): the wrapper↔jar flag contract. android-re-mcp's
 * DexHandler emits exactly these CLI flags (the string literals in
 * handlers/dex.py; the jadx flags --single-class and --no-res are not CLI
 * flags). The A3 flag table makes an unknown flag a usage error, so every
 * emitted flag must be declared here. The list is hard-coded on purpose:
 * a wrapper change must update both sides and this test.
 */
class CliFlagsInventoryTest {

    /** The 13 flags android-re-mcp's dex handler emits. */
    static final List<String> WRAPPER_FLAGS = List.of(
            "allow-ambiguous-odex",
            "allow-cdex",
            "api",
            "args-file",
            "class",
            "classes",
            "era",
            "limit",
            "max-issues",
            "ops",
            "out",
            "scan",
            "to");

    @Test
    void everyWrapperEmittedFlagIsDeclared() {
        Set<String> declared = Main.FLAGS.stream()
                .map(Main.FlagSpec::name)
                .collect(Collectors.toSet());
        for (String flag : WRAPPER_FLAGS) {
            assertTrue(declared.contains(flag),
                    "the wrapper emits --" + flag + " but Main's flag table does not declare it");
        }
    }

    @Test
    void booleanAndValueFlagsMatchTheWrapperUsage() {
        // the wrapper passes values for these; the rest are switches.
        // max-entry-mb is CLI-only (not wrapper-emitted) and takes a value.
        List<String> valueFlags = List.of("api", "args-file", "class", "era", "limit",
                "max-issues", "max-entry-mb", "ops", "out", "to");
        for (Main.FlagSpec spec : Main.FLAGS) {
            if (valueFlags.contains(spec.name())) {
                assertTrue(spec.takesValue(), "--" + spec.name() + " must take a value");
            } else {
                assertFalse(spec.takesValue(), "--" + spec.name() + " must be boolean");
            }
        }
    }
}
