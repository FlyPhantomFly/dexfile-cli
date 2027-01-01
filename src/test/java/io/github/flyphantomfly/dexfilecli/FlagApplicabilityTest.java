package io.github.flyphantomfly.dexfilecli;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.*;

/**
 * DXF-9: a declared flag on a subcommand that does not read it was accepted and ignored
 * ({@code info x.dex --usage}, {@code info x.dex --max-issues 5}, {@code strings x.dex --calls} exited 0).
 * It is now a usage error naming the subcommand and its flags.
 */
class FlagApplicabilityTest {

    private static String[] argv(String cmd, Main.FlagSpec flag) {
        List<String> args = new ArrayList<>(List.of(cmd));
        if (!cmd.equals("version")) {
            args.add("in.dex");
        }
        if (cmd.equals("merge") || cmd.equals("recover")) {
            args.add("other.dex");
        }
        args.add("--" + flag.name());
        if (flag.takesValue()) {
            args.add("1");
        }
        return args.toArray(String[]::new);
    }

    static Stream<Arguments> foreignFlags() {
        List<Arguments> cases = new ArrayList<>();
        for (String cmd : Main.SUBCOMMANDS) {
            List<String> accepted = Main.COMMAND_FLAGS.get(cmd);
            for (Main.FlagSpec flag : Main.FLAGS) {
                if (!flag.name().equals("args-file") && !accepted.contains(flag.name())) {
                    cases.add(Arguments.of(cmd, flag));
                }
            }
        }
        return cases.stream();
    }

    @ParameterizedTest(name = "{0} --{1}")
    @MethodSource("foreignFlags")
    void aFlagTheSubcommandDoesNotTakeIsAUsageError(String cmd, Main.FlagSpec flag) {
        Commands.UsageException e = assertThrows(Commands.UsageException.class,
                () -> Main.run(argv(cmd, flag)));
        assertTrue(e.getMessage().startsWith("'" + cmd + "' does not take --" + flag.name() + ";"),
                e.getMessage());
        for (String own : Main.COMMAND_FLAGS.get(cmd)) {
            assertTrue(e.getMessage().contains("--" + own), "the message lists --" + own + ": " + e.getMessage());
        }
    }

    static Stream<Arguments> ownFlags() {
        List<Arguments> cases = new ArrayList<>();
        for (String cmd : Main.SUBCOMMANDS) {
            for (String name : Main.COMMAND_FLAGS.get(cmd)) {
                Main.FlagSpec flag = Main.FLAGS.stream().filter(f -> f.name().equals(name)).findFirst().orElseThrow();
                cases.add(Arguments.of(cmd, flag));
            }
        }
        return cases.stream();
    }

    @ParameterizedTest(name = "{0} --{1}")
    @MethodSource("ownFlags")
    void aFlagTheSubcommandTakesIsNotRefusedAsForeign(String cmd, Main.FlagSpec flag) {
        // the input does not exist, so the call fails later; only the applicability check is under test
        try {
            Main.run(argv(cmd, flag));
        } catch (Commands.UsageException e) {
            assertFalse(e.getMessage().contains("does not take"), e.getMessage());
        } catch (RuntimeException | Error e) {
            // a missing input or a bad value: past the check
        }
    }

    @Test
    void theReportedReproductionsAreRefused() {
        for (String[] args : List.of(
                new String[]{"info", "x.dex", "--usage"},
                new String[]{"info", "x.dex", "--max-issues", "5"},
                new String[]{"strings", "x.dex", "--calls"},
                new String[]{"repair", "x.dex", "--api", "30"},
                new String[]{"version", "--limit=3"})) {
            assertThrows(Commands.UsageException.class, () -> Main.run(args), String.join(" ", args));
        }
    }

    @Test
    void everySubcommandHasAFlagListAndEveryFlagBelongsToOne() {
        assertEquals(new HashSet<>(Main.SUBCOMMANDS), Main.COMMAND_FLAGS.keySet());
        Set<String> declared = Main.FLAGS.stream().map(Main.FlagSpec::name).collect(Collectors.toSet());
        Set<String> used = new HashSet<>(Set.of("args-file"));
        Main.COMMAND_FLAGS.values().forEach(used::addAll);
        assertEquals(declared, used);
    }
}
