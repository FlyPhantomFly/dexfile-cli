package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.analysis.AnalyzedMethod;
import com.v7878.dex.analysis.Position;
import com.v7878.dex.analysis.Register;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.immutable.bytecode.Instruction;
import com.v7878.dex.immutable.bytecode.InstructionNrc;
import com.v7878.dex.immutable.bytecode.InstructionNv5c;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;

/** xrefs --reflections: the classes code loads by name, where the name is a constant. */
final class ReflectionScan {

    private static final TypeId CLASS = TypeId.of("Ljava/lang/Class;");
    private static final TypeId STRING = TypeId.of("Ljava/lang/String;");

    private ReflectionScan() {
    }

    /**
     * Class.forName and loadClass, by shape: loadClass is called through any
     * ClassLoader subclass, an app's own included, so its owner is not checked.
     */
    static boolean loadsByName(MethodId id) {
        List<TypeId> parameters = id.getProto().getParameterTypes();
        if (parameters.isEmpty() || !parameters.get(0).equals(STRING)
                || !id.getProto().getReturnType().equals(CLASS)) {
            return false;
        }
        return id.getName().equals("forName") ? id.getDeclaringClass().equals(CLASS)
                : id.getName().equals("loadClass");
    }

    static Map<String, Object> reflections(String input, int limit, Integer apiOverride, String era) {
        List<Object> rows = new ArrayList<>();
        List<Object> skipped = new ArrayList<>();
        Set<String> targets = new TreeSet<>();
        int[] n = new int[4]; // calls, dexes, unreadable classes, calls with an unresolved name
        visit(input, apiOverride, era, false, skipped, unit -> {
            n[1]++;
            Set<MethodId> wanted = new HashSet<>();
            for (MethodId id : unit.rr().cache().getMethods()) {
                if (loadsByName(id)) {
                    wanted.add(id);
                }
            }
            if (wanted.isEmpty()) {
                return true;
            }
            boolean legacy = unit.rr().version().isMilestone();
            n[2] += CodeWalk.classes(unit.rr().cache(), cls -> {
                // one analysis per method, however many calls
                ReachingConstants.Methods methods = new ReachingConstants.Methods(cls, legacy, wanted::contains);
                CodeWalk.code(cls, (c, m, offset, ins, ref) -> {
                    if (!(ref instanceof MethodId id) || !wanted.contains(id)) {
                        return;
                    }
                    AnalyzedMethod analyzed = methods.analyze(m);
                    Set<String> names = new TreeSet<>();
                    Set<String> unresolved = new TreeSet<>();
                    if (analyzed == null) {
                        unresolved.add(methods.failure());
                    } else {
                        resolve(analyzed, methods.position(offset), id, names, unresolved);
                    }
                    targets.addAll(names);
                    if (!unresolved.isEmpty()) {
                        n[3]++;
                    }
                    if (n[0]++ < limit) {
                        rows.add(row(unit, c, m, offset, ins, id, names, unresolved));
                    }
                });
            });
            return true;
        });
        Map<String, Object> out = Json.obj("input", input, "total", n[0], "shown", rows.size(),
                "truncated", n[0] > rows.size(), "unresolved_total", n[3], "targets", targets,
                "calls", rows, "dexes_scanned", n[1]);
        XrefsCommand.report(out, n[2], skipped);
        return out;
    }

    private static Map<String, Object> row(DexUnit unit, ClassDef c, MethodDef m, int offset, Instruction ins,
                                           MethodId id, Set<String> names, Set<String> unresolved) {
        Map<String, Object> row = Json.obj("class", c.getType().getName(), "method", CodeWalk.signature(m),
                "offset", offset, "op", ins.getName(), "api", References.key(id), "targets", names);
        if (!unresolved.isEmpty()) {
            row.put("unresolved", unresolved);
        }
        return unit.label(row);
    }

    /** Every value that can reach the name argument: strings go to *names*, the rest to *unresolved*. */
    private static void resolve(AnalyzedMethod method, Position call, MethodId id,
                                Set<String> names, Set<String> unresolved) {
        Instruction ins = call.instruction();
        // the receiver takes the first register of an instance call; Class.forName is static
        int argument = id.getDeclaringClass().equals(CLASS) ? 0 : 1;
        int slot;
        if (ins instanceof InstructionNv5c i) {
            slot = argument == 0 ? i.getRegister1() : i.getRegister2();
        } else if (ins instanceof InstructionNrc i) {
            slot = i.getStartRegister() + argument;
        } else {
            unresolved.add("called through a method handle");
            return;
        }
        if (!call.isRuntimeReachable()) {
            unresolved.add("unreachable code");
            return;
        }
        Register name = call.before().at(slot);
        if (name.isUndefined()) {
            unresolved.add("an undefined register");
            return;
        }
        for (ReachingConstants.Leaf leaf : ReachingConstants.leaves(method, name)) {
            if (leaf instanceof ReachingConstants.Zero) {
                unresolved.add("null");
            } else if (leaf instanceof ReachingConstants.Parameter || leaf instanceof ReachingConstants.Undefined) {
                unresolved.add("a parameter");
            } else if (leaf instanceof ReachingConstants.TooDeep) {
                unresolved.add("too many sources");
            } else if (leaf instanceof ReachingConstants.Made made) {
                Object ref = made.reference();
                if (ref instanceof String constant) {
                    names.add(constant);
                } else {
                    Instruction by = made.instruction();
                    unresolved.add(ref == null ? by.getName() : by.getName() + " " + XrefsCommand.show(ref));
                }
            }
        }
    }
}
