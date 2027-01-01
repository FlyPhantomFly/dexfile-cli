package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;

import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.InvalidPathException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * dexfile-cli — read, convert, patch, assemble and split dex files through
 * the com.v7878.dex (DexFile) model. One JSON object per invocation on
 * stdout; logs on stderr; exit codes: 0 ok, 1 unexpected error, 2 usage,
 * 3 not-a-dex, 4 invalid-dex, 5 ambiguous-odex.
 */
public final class Main {

    static {
        // A5: force UTF-8 output before anything prints (LC_ALL=C mangles
        // non-ASCII otherwise; -Dstdout.encoding does not fix the args).
        System.setOut(new PrintStream(new FileOutputStream(FileDescriptor.out), true, StandardCharsets.UTF_8));
        System.setErr(new PrintStream(new FileOutputStream(FileDescriptor.err), true, StandardCharsets.UTF_8));
    }

    private static final String USAGE = """
            usage:
              dexfile-cli info <dex|container|vdex> [--api N] [--classes] [--limit N]
              dexfile-cli extract <apk|dex|vdex> [--out DIR] [--api N] [--max-entry-mb N]
              dexfile-cli convert <in> --to 007|009|012|013|035|036|037|038|039|040|041|cdex001 [--out PATH] [--api N]
              dexfile-cli patch <dex|container|apk> --ops <ops.json> [--out PATH|DIR] [--dry-run] [--api N]
              dexfile-cli assemble <smali_file> [--out PATH] [--api N]
              dexfile-cli split <dex> [--out DIR] [--api N]
              dexfile-cli outline <dex|container|apk> --class <dotted class name> [--api N]
              dexfile-cli validate <dex|container|apk> [--max-issues N] [--api N]
              dexfile-cli merge <dex...> [--out PATH] [--api N] [--allow-cdex]
              dexfile-cli disassemble <dex|container|apk> --class C [--method M [--descriptor D]] [--out PATH]
              dexfile-cli xrefs <dex|container|apk> --class C[,C2...] [--method M | --field F] [--descriptor D] [--limit N]
                          or: --class C --method M [--descriptor D] --args
                          or: --string S
                          or: --reflections
              dexfile-cli strings <dex|container|apk> [--regex R] [--usage] [--limit N]
              dexfile-cli methods <dex|container|apk> [--class-filter S] [--method-filter S] [--flag NATIVE] [--calls] [--limit N]
              dexfile-cli hierarchy <dex|container|apk> --class C [--method M [--descriptor D]] [--trivial-throw] [--limit N]
              dexfile-cli repair <dex> [--out PATH]
              dexfile-cli coverage <dex|container|apk> [--limit N] [--api N]
              dexfile-cli recover <base dex> <restored dex> [--out PATH] [--limit N] [--api N]
              dexfile-cli version

            flags (a subcommand takes the flags on its usage line, plus --api and --era on every
            subcommand but repair and version, and --args-file on all):
              --api N                     pin the target-API interpretation (read + write); must be >= 1
              --era dalvik|art            pin the runtime era on read + write
              --limit N                   listing cap (info --classes 100; xrefs, strings, methods,
                                          hierarchy, coverage and recover 200)
              --out DIR|PATH              output location
              --to VERSION                convert target version (007-041 or cdex001;
                                          milestones round-trip their own version only)
              --ops FILE                  patch ops file
              --class NAME                the class, dotted or as a descriptor
              --method NAME, --field NAME the member (disassemble, xrefs, hierarchy)
              --descriptor D              one overload, e.g. (I)V, or a field's type
              --string S                  xrefs: an exact string
              --reflections               xrefs: the classes loaded by name (Class.forName, loadClass)
              --args                      xrefs: the constants that reach each argument of each call to the method
              --regex R                   strings: a Java regex, matched anywhere in the string
              --usage                     strings: only strings in use, with the methods that use them
              --class-filter, --method-filter S  methods: part of the class or method name
              --flag NAME                 methods: only those with this access flag
              --calls                     methods: add callers and callees
              --trivial-throw             hierarchy: count a body that only throws a new exception as trivial
              --dry-run                   patch: report matches and affected methods, write nothing
              --max-issues N              validate issue cap; must be >= 1
              --max-entry-mb N            extract per-entry size cap in MiB (default 256; 0 disables)
              --args-file FILE            UTF-8 JSON array of args replacing the argument list
              --scan                      info: walk instruction bodies (odex/ambiguity report)
              --classes                   info: list classes
              --allow-ambiguous-odex      proceed past era-ambiguous odex opcodes
                                          (convert/patch/merge/split/recover; warning in the JSON)
              --allow-cdex                merge: write cdex output

            flags accept --flag value or --flag=value; a value flag with no value, an unknown
            flag, and a flag the subcommand does not take, are usage errors (exit 2).
            ops file: a JSON array of operations:
              {"op": "replace-const-string", "old": "...", "new": "..."}
              {"op": "rename", "target": "class|method|field", "class": "a.b.C",
                     ["name": "foo"], "new_name": "bar"}
              {"op": "retarget-invoke", "class": "a.b.C", "name": "foo", "to_class": "x.y.Z"}
              {"op": "flip-flags", "class": "a.b.C", ["method": "m" | "field": "f"],
                     "set": ["STATIC"], "clear": ["FINAL"]}
              {"op": "replace-method-body", "class": "a.b.C", "method": "m",
                     "smali": "<body fragment, or a full .method block whose header names
                               the method's own name(params)return; flags are preserved>"}
              {"op": "return-constant", "class": "a.b.C", "method": "m", "value": true}
              {"op": "add-method", "class": "a.b.C", "smali": "<a full .method block>"}
              {"op": "add-class", "smali": "<a full class>", ["dex": "classes2.dex"]}
              {"op": "delete-class", "class": "a.b.C"}
              every op on a method or field takes an optional "descriptor" to pick one overload;
              replace-const-string takes "annotations": true to reach annotation values too
            """;

    record FlagSpec(String name, boolean takesValue) {
    }

    /** The registered subcommands — the switch in {@link #run} dispatches
     * exactly these, and the usage text lists exactly these (the two are
     * bound together by CliFlagsInventoryTest). */
    static final List<String> SUBCOMMANDS = List.of(
            "info", "extract", "convert", "patch", "assemble",
            "split", "outline", "validate", "merge",
            "disassemble", "xrefs", "strings", "methods", "hierarchy",
            "repair", "coverage", "recover", "version");

    /** The declared flags: exactly the ones Main reads today, plus --max-entry-mb (A1) and --args-file (A5). */
    // package-private for CliFlagsInventoryTest (the wrapper<jar> contract)
    static final List<FlagSpec> FLAGS = List.of(
            new FlagSpec("api", true),
            new FlagSpec("era", true),
            new FlagSpec("limit", true),
            new FlagSpec("out", true),
            new FlagSpec("to", true),
            new FlagSpec("ops", true),
            new FlagSpec("class", true),
            new FlagSpec("max-issues", true),
            new FlagSpec("max-entry-mb", true),
            new FlagSpec("args-file", true),
            new FlagSpec("method", true),
            new FlagSpec("field", true),
            new FlagSpec("descriptor", true),
            new FlagSpec("string", true),
            new FlagSpec("regex", true),
            new FlagSpec("class-filter", true),
            new FlagSpec("method-filter", true),
            new FlagSpec("flag", true),
            new FlagSpec("reflections", false),
            new FlagSpec("args", false),
            new FlagSpec("usage", false),
            new FlagSpec("calls", false),
            new FlagSpec("trivial-throw", false),
            new FlagSpec("dry-run", false),
            new FlagSpec("classes", false),
            new FlagSpec("scan", false),
            new FlagSpec("allow-ambiguous-odex", false),
            new FlagSpec("allow-cdex", false));

    /**
     * DXF-9: the flags each subcommand reads, taken from what its branch in {@link #run} passes on.
     * A declared flag the subcommand does not take is a usage error instead of being ignored.
     * --args-file is consumed before parsing, so every subcommand accepts it.
     */
    static final Map<String, List<String>> COMMAND_FLAGS = Map.ofEntries(
            Map.entry("info", List.of("api", "era", "classes", "limit", "scan")),
            Map.entry("extract", List.of("out", "api", "era", "max-entry-mb")),
            Map.entry("convert", List.of("to", "out", "api", "era", "allow-ambiguous-odex")),
            Map.entry("patch", List.of("ops", "out", "dry-run", "api", "era", "allow-ambiguous-odex")),
            Map.entry("assemble", List.of("out", "api", "era")),
            Map.entry("split", List.of("out", "api", "era", "allow-ambiguous-odex")),
            Map.entry("outline", List.of("class", "api", "era")),
            Map.entry("validate", List.of("max-issues", "api", "era")),
            Map.entry("merge", List.of("out", "api", "era", "allow-ambiguous-odex", "allow-cdex")),
            Map.entry("disassemble", List.of("class", "method", "descriptor", "out", "api", "era")),
            Map.entry("xrefs", List.of("class", "method", "field", "descriptor", "string", "reflections", "args",
                    "limit", "api", "era")),
            Map.entry("strings", List.of("regex", "usage", "limit", "api", "era")),
            Map.entry("methods", List.of("class-filter", "method-filter", "flag", "calls", "limit", "api", "era")),
            Map.entry("hierarchy", List.of("class", "method", "descriptor", "trivial-throw", "limit", "api", "era")),
            Map.entry("repair", List.of("out")),
            Map.entry("coverage", List.of("limit", "api", "era")),
            Map.entry("recover", List.of("out", "limit", "api", "era", "allow-ambiguous-odex")),
            Map.entry("version", List.of()));

    public static void main(String[] args) {
        int exit;
        try {
            exit = run(args);
        } catch (DexIO.NotADexFile e) {
            System.err.println("not-a-dex: " + e.getMessage());
            System.out.println(Json.encode(Json.obj("error", String.valueOf(e.getMessage()),
                    "kind", "not_a_dex")));
            exit = 3;
        } catch (DexIO.InvalidDexFile e) {
            System.err.println("invalid-dex: " + e.getMessage());
            System.out.println(Json.encode(Json.obj("error", String.valueOf(e.getMessage()),
                    "kind", "invalid_dex")));
            exit = 4;
        } catch (Commands.AmbiguousOdexException e) {
            System.err.println("ambiguous-odex: " + e.getMessage());
            System.out.println(Json.encode(Json.obj("error", String.valueOf(e.getMessage()),
                    "kind", "ambiguous_odex")));
            exit = 5;
        } catch (InvalidPathException e) {
            // A5: non-ASCII paths under a C locale cannot be encoded by the JDK's
            // sun.jnu.encoding; --args-file carries non-ASCII ARGS, but file paths
            // themselves stay at the mercy of the launcher. Say so and exit 2.
            System.err.println("path-encoding: " + e.getMessage());
            System.out.println(Json.encode(Json.obj("error",
                    "a path cannot be encoded under this locale ("
                            + System.getProperty("sun.jnu.encoding") + "): run under a UTF-8 "
                            + "locale (e.g. LC_ALL=C.UTF-8); --args-file fixes arguments, "
                            + "not file paths",
                    "kind", "usage")));
            exit = 2;
        } catch (Commands.UsageException e) {
            System.err.println("usage: " + e.getMessage());
            System.out.println(Json.encode(Json.obj("error", String.valueOf(e.getMessage()),
                    "kind", "usage")));
            exit = 2;
        } catch (Throwable e) {
            // C5: Errors must not escape with no JSON on stdout — a deeply
            // nested JSON input used to die as a bare StackOverflowError (rc 1,
            // empty output). Json.parse now caps nesting itself, but any other
            // Error still lands here with the same machine-readable shape.
            System.err.println("error: " + e);
            System.out.println(Json.encode(Json.obj("error", String.valueOf(e),
                    "kind", "unexpected")));
            exit = 1;
        }
        System.exit(exit);
    }

    // package-private for the CLI-behavior tests (CliBehaviorTest); main()
    // remains the only production caller
    static int run(String[] rawArgs) {
        String[] args = resolveArgsFile(rawArgs);
        if (args.length == 0) {
            System.err.print(USAGE);
            System.out.println(Json.encode(Json.obj("error", "no subcommand", "kind", "usage",
                    "usage", USAGE_LINES())));
            return 2;
        }
        String cmd = args[0].equals("--version") ? "version" : args[0];
        Map<String, String> flags = new LinkedHashMap<>();
        List<String> positional = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("--")) {
                String token = args[i].substring(2);
                String key;
                String value = null;
                int eq = token.indexOf('=');
                if (eq > 0) { // --flag=value is accepted and documented
                    key = token.substring(0, eq);
                    value = token.substring(eq + 1);
                } else {
                    key = token;
                }
                FlagSpec spec = lookup(key);
                if (spec == null) {
                    throw new Commands.UsageException("unknown flag '--" + key + "'");
                }
                if (spec.takesValue()) {
                    if (value == null) {
                        if (i + 1 >= args.length || args[i + 1].startsWith("--")) {
                            throw new Commands.UsageException("--" + key + " expects a value");
                        }
                        value = args[++i];
                    }
                    flags.put(key, value);
                } else {
                    if (value != null) {
                        throw new Commands.UsageException("--" + key + " takes no value");
                    }
                    flags.put(key, "true");
                }
            } else if (args[i].startsWith("-") && args[i].length() > 1) {
                // a single-dash token is never a path here; reading it as one
                // made "merge a b -o out" try to open "-o" as a dex
                throw new Commands.UsageException(
                        "unknown flag '" + args[i] + "' (this CLI uses long --flags)");
            } else {
                positional.add(args[i]);
            }
        }
        List<String> accepted = COMMAND_FLAGS.get(cmd);
        if (accepted != null) {
            for (String key : flags.keySet()) {
                if (!key.equals("args-file") && !accepted.contains(key)) {
                    throw new Commands.UsageException("'" + cmd + "' does not take --" + key + "; it takes "
                            + (accepted.isEmpty() ? "no flags"
                            : String.join(", ", accepted.stream().map(f -> "--" + f).toList())));
                }
            }
        }
        Integer api = intFlag(flags, "api", 1);
        String era = flags.get("era");
        if (era != null && !era.equals("dalvik") && !era.equals("art")) {
            throw new Commands.UsageException("--era expects 'dalvik' or 'art', got '" + era + "'");
        }
        boolean allowAmbiguous = flags.containsKey("allow-ambiguous-odex");
        boolean scan = flags.containsKey("scan");
        Integer limit = intFlag(flags, "limit", 0);
        Integer maxEntryMb = intFlag(flags, "max-entry-mb", 0);

        Map<String, Object> out;
        switch (cmd) {
            case "info" -> {
                require(positional.size() == 1, "info needs exactly one input file");
                boolean listClasses = flags.containsKey("classes");
                int limitValue = limit != null ? limit : 100;
                out = Commands.info(positional.get(0), api, listClasses, limitValue, era, scan);
            }
            case "extract" -> {
                require(positional.size() == 1, "extract needs exactly one input file");
                out = Commands.extract(positional.get(0), flags.get("out"), api, era, maxEntryMb);
            }
            case "convert" -> {
                require(positional.size() == 1, "convert needs exactly one input file");
                require(flags.containsKey("to"), "convert needs --to 007|009|012|013|035|036|037|038|039|040|041|cdex001");
                out = Commands.convert(positional.get(0), flags.get("to"), flags.get("out"), api, era, allowAmbiguous);
            }
            case "patch" -> {
                require(positional.size() == 1, "patch needs exactly one input file");
                require(flags.containsKey("ops"), "patch needs --ops <ops.json>");
                out = PatchCommand.patch(positional.get(0), flags.get("ops"), flags.get("out"), api, era, allowAmbiguous,
                        flags.containsKey("dry-run"));
            }
            case "assemble" -> {
                require(positional.size() == 1, "assemble needs exactly one smali file");
                out = Commands.assemble(positional.get(0), flags.get("out"), api, era);
            }
            case "outline" -> {
                require(positional.size() == 1, "outline needs exactly one input file");
                require(flags.containsKey("class"), "outline needs --class <dotted class name>");
                out = Commands.outline(positional.get(0), flags.get("class"), api, era);
            }
            case "split" -> {
                require(positional.size() == 1, "split needs exactly one dex file");
                out = Commands.split(positional.get(0), flags.get("out"), api, era, allowAmbiguous);
            }
            case "validate" -> {
                require(positional.size() == 1, "validate needs exactly one input file");
                out = Commands.validate(positional.get(0), api, intFlag(flags, "max-issues", 1), era);
            }
            case "merge" -> {
                require(positional.size() >= 2, "merge needs at least two dex files");
                out = Commands.merge(positional, flags.get("out"), api, era, allowAmbiguous,
                        flags.containsKey("allow-cdex"));
            }
            case "disassemble" -> {
                require(positional.size() == 1, "disassemble needs exactly one input file");
                require(flags.containsKey("class"), "disassemble needs --class <class name>");
                out = DisassembleCommand.disassemble(positional.get(0), flags.get("class"), flags.get("method"),
                        flags.get("descriptor"), flags.get("out"), api, era);
            }
            case "xrefs" -> {
                require(positional.size() == 1, "xrefs needs exactly one input file");
                if (flags.containsKey("reflections")) {
                    for (String other : List.of("class", "method", "field", "descriptor", "string", "args")) {
                        require(!flags.containsKey(other), "--reflections does not go with --" + other);
                    }
                    out = ReflectionScan.reflections(positional.get(0), limit != null ? limit : 200, api, era);
                    break;
                }
                if (flags.containsKey("args")) {
                    for (String other : List.of("field", "string")) {
                        require(!flags.containsKey(other), "--args does not go with --" + other);
                    }
                    require(flags.containsKey("class") && flags.containsKey("method"),
                            "--args needs --class and --method");
                    out = ArgsScan.args(positional.get(0), XrefsCommand.query(flags.get("class"), flags.get("method"),
                            null, flags.get("descriptor"), null), limit != null ? limit : 200, api, era);
                    break;
                }
                out = XrefsCommand.xrefs(positional.get(0), XrefsCommand.query(flags.get("class"),
                        flags.get("method"), flags.get("field"), flags.get("descriptor"), flags.get("string")),
                        limit != null ? limit : 200, api, era);
            }
            case "strings" -> {
                require(positional.size() == 1, "strings needs exactly one input file");
                out = StringsCommand.strings(positional.get(0), flags.get("regex"), flags.containsKey("usage"),
                        limit != null ? limit : 200, api, era);
            }
            case "methods" -> {
                require(positional.size() == 1, "methods needs exactly one input file");
                out = MethodsCommand.methods(positional.get(0), flags.get("class-filter"), flags.get("method-filter"),
                        flags.get("flag"), flags.containsKey("calls"), limit != null ? limit : 200, api, era);
            }
            case "hierarchy" -> {
                require(positional.size() == 1, "hierarchy needs exactly one input file");
                require(flags.containsKey("class"), "hierarchy needs --class <class name>");
                require(flags.containsKey("method") || !flags.containsKey("descriptor"),
                        "--descriptor needs --method");
                require(flags.containsKey("method") || !flags.containsKey("trivial-throw"),
                        "--trivial-throw needs --method");
                out = HierarchyCommand.hierarchy(positional.get(0), flags.get("class"), flags.get("method"),
                        flags.get("descriptor"), flags.containsKey("trivial-throw"), limit != null ? limit : 200,
                        api, era);
            }
            case "repair" -> {
                require(positional.size() == 1, "repair needs exactly one dex file");
                out = Commands.repair(positional.get(0), flags.get("out"));
            }
            case "coverage" -> {
                require(positional.size() == 1, "coverage needs exactly one input file");
                out = Commands.coverage(positional.get(0), limit != null ? limit : 200, api, era);
            }
            case "recover" -> {
                require(positional.size() == 2, "recover needs two dex files: the base and the restored dump");
                out = Commands.recover(positional.get(0), positional.get(1), flags.get("out"),
                        limit != null ? limit : 200, api, era, allowAmbiguous);
            }
            case "version" -> {
                require(positional.isEmpty(), "version takes no arguments");
                out = version();
            }
            default -> {
                System.err.print(USAGE);
                System.out.println(Json.encode(Json.obj("error", "unknown subcommand '" + cmd + "'",
                        "kind", "usage", "usage", USAGE_LINES())));
                return 2;
            }
        }
        System.out.println(Json.encode(out));
        return 0;
    }

    /**
     * A5: when --args-file is present, the file's UTF-8 JSON array of strings
     * replaces the argument list entirely (the launcher's decoding is beyond
     * repair under a C locale; the file path itself must be ASCII).
     */
    private static String[] resolveArgsFile(String[] args) {
        for (int i = 0; i < args.length; i++) {
            // the flag itself, not any argument that starts with its name (--args-files)
            if (args[i].equals("--args-file") || args[i].startsWith("--args-file=")) {
                String value;
                if (args[i].startsWith("--args-file=")) {
                    value = args[i].substring("--args-file=".length());
                } else if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
                    value = args[i + 1];
                } else {
                    throw new Commands.UsageException("--args-file expects a file path");
                }
                String content;
                try {
                    content = java.nio.file.Files.readString(java.nio.file.Path.of(value),
                            StandardCharsets.UTF_8);
                } catch (java.io.IOException e) {
                    throw new Commands.UsageException("cannot read --args-file '" + value
                            + "': " + e.getMessage());
                }
                Object parsed;
                try {
                    parsed = Json.parse(content);
                } catch (IllegalArgumentException e) {
                    // the caller's file, not an internal error: exit 2, not 1
                    throw new Commands.UsageException("--args-file '" + value + "' is not valid JSON: "
                            + e.getMessage());
                }
                if (!(parsed instanceof List<?> list) || list.isEmpty()) {
                    throw new Commands.UsageException("--args-file must contain a non-empty "
                            + "JSON array of strings");
                }
                String[] out = new String[list.size()];
                for (int j = 0; j < list.size(); j++) {
                    if (!(list.get(j) instanceof String s)) {
                        throw new Commands.UsageException("--args-file element " + j
                                + " is not a string");
                    }
                    out[j] = s;
                }
                return out;
            }
        }
        return args;
    }

    /** The build's own version and the library it carries, from the resource the build fills in. */
    static Map<String, Object> version() {
        java.util.Properties build = new java.util.Properties();
        try (var in = Main.class.getResourceAsStream("build.properties")) {
            build.load(in);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
        return Json.obj("name", "dexfile-cli", "version", build.getProperty("version"),
                "dexfile", build.getProperty("dexfile"));
    }

    private static FlagSpec lookup(String name) {
        for (FlagSpec spec : FLAGS) {
            if (spec.name().equals(name)) {
                return spec;
            }
        }
        return null;
    }

    private static void require(boolean ok, String message) {
        if (!ok) {
            throw new Commands.UsageException(message);
        }
    }

    /** A3: no "true" sentinel; non-integer and below-min values are usage errors. */
    private static Integer intFlag(Map<String, String> flags, String key, int min) {
        String raw = flags.get(key);
        if (raw == null) {
            return null;
        }
        int value;
        try {
            value = Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            throw new Commands.UsageException("--" + key + " expects an integer, got '" + raw + "'");
        }
        if (value < min) {
            throw new Commands.UsageException("--" + key + " must be >= " + min + ", got " + value);
        }
        return value;
    }

    static String USAGE_LINES() {
        return USAGE.strip();
    }
}
