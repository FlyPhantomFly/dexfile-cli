package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexVersion;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The subcommands as Main and the tests call them; each lives in its own
 * {@code *Command} class ({@code Main.SUBCOMMANDS} is the registry). Every
 * command returns one JSON object (encoded by Main on stdout) and throws
 * {@link UsageException} for bad arguments; dex-format errors propagate as
 * DexIO.NotADexFile / DexIO.InvalidDexFile for Main's exit-code mapping.
 */
final class Commands {

    private Commands() {
    }

    static final class UsageException extends RuntimeException {
        UsageException(String message) {
            super(message);
        }
    }

    static final class AmbiguousOdexException extends RuntimeException {
        AmbiguousOdexException(String message) {
            super(message);
        }
    }

    static Map<String, Object> info(String file, Integer apiOverride, boolean listClasses, int limit, String era, boolean scan) {
        return InfoCommand.info(file, apiOverride, listClasses, limit, era, scan);
    }

    static Map<String, Object> extract(String input, String outDir, Integer apiOverride, String era, Integer maxEntryMb) {
        return ExtractCommand.extract(input, outDir, apiOverride, era, maxEntryMb);
    }

    static Map<String, Object> convert(String input, String toVersion, String outPath, Integer apiOverride, String era, boolean allowAmbiguous) {
        return ConvertCommand.convert(input, toVersion, outPath, apiOverride, era, allowAmbiguous);
    }

    static Map<String, Object> assemble(String smaliPath, String outPath, Integer apiOverride, String era) {
        return AssembleCommand.assemble(smaliPath, outPath, apiOverride, era);
    }

    static Map<String, Object> outline(String input, String classArg, Integer apiOverride, String era) {
        return OutlineCommand.outline(input, classArg, apiOverride, era);
    }

    static Map<String, Object> split(String input, String outDir, Integer apiOverride, String era, boolean allowAmbiguous) {
        return SplitCommand.split(input, outDir, apiOverride, era, allowAmbiguous);
    }

    static Map<String, Object> validate(String input, Integer apiOverride, Integer maxIssues, String era) {
        return ValidateCommand.validate(input, apiOverride, maxIssues, era);
    }

    static Map<String, Object> merge(List<String> inputs, String outPath, Integer apiOverride, String era, boolean allowAmbiguous, boolean allowCdex) {
        return MergeCommand.merge(inputs, outPath, apiOverride, era, allowAmbiguous, allowCdex);
    }

    static Map<String, Object> patch(String input, String opsPath, String outPath, Integer apiOverride, String era,
                                     boolean allowAmbiguous) {
        return PatchCommand.patch(input, opsPath, outPath, apiOverride, era, allowAmbiguous, false);
    }

    static Map<String, Object> repair(String input, String outPath) {
        return RepairCommand.repair(input, outPath);
    }

    static Map<String, Object> coverage(String input, int limit, Integer apiOverride, String era) {
        return CoverageCommand.coverage(input, limit, apiOverride, era);
    }

    static Map<String, Object> recover(String base, String restored, String outPath, int limit, Integer apiOverride,
                                       String era, boolean allowAmbiguous) {
        return RecoverCommand.recover(base, restored, outPath, limit, apiOverride, era, allowAmbiguous);
    }

    static Set<Integer> ambiguousBytes(DexVersion version) {
        return OdexGuard.ambiguousBytes(version);
    }

    static DexVersion parseVersion(String s) {
        return DexOutput.parseVersion(s);
    }
}
