package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.Opcode;
import com.v7878.dex.analysis.AnalysisOptions;
import com.v7878.dex.analysis.AnalyzedMethod;
import com.v7878.dex.analysis.Position;
import com.v7878.dex.analysis.Register;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.immutable.bytecode.Instruction;
import com.v7878.dex.immutable.bytecode.InstructionN1c;
import com.v7878.dex.immutable.bytecode.InstructionNrc;
import com.v7878.dex.immutable.bytecode.InstructionNv5c;
import com.v7878.dex.immutable.bytecode.iface.SingleReferenceInstruction;
import com.v7878.dex.rewriter.LegacyRewriter;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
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

    private static final LegacyRewriter LEGACY = new LegacyRewriter();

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
                AnalyzedMethod[] last = new AnalyzedMethod[1]; // one analysis per method, however many calls
                String[] failure = new String[1];
                MethodDef[] of = new MethodDef[1];
                int[] call = new int[1]; // which matching call of the method this is
                CodeWalk.code(cls, (c, m, offset, ins, ref) -> {
                    if (!(ref instanceof MethodId id) || !wanted.contains(id)) {
                        return;
                    }
                    if (of[0] != m) {
                        of[0] = m;
                        last[0] = null;
                        failure[0] = null;
                        call[0] = 0;
                        try {
                            // the analysis knows only the modern instruction set
                            last[0] = AnalyzedMethod.analyze(c.getType(), legacy ? LEGACY.rewriteMethodDef(m) : m,
                                    AnalysisOptions.defaultOptions().withVerification(false));
                        } catch (RuntimeException e) {
                            failure[0] = "the method does not analyze: " + e.getMessage();
                        }
                    }
                    Set<String> names = new TreeSet<>();
                    Set<String> unresolved = new TreeSet<>();
                    if (last[0] == null) {
                        unresolved.add(failure[0]);
                    } else {
                        // offset is the input's; a rewrite may move the call but keeps the order
                        Position at = legacy ? nthCall(last[0], wanted, call[0]++)
                                : last[0].getPositions().get(offset);
                        resolve(last[0], at, id, names, unresolved);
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

    private static Position nthCall(AnalyzedMethod method, Set<MethodId> wanted, int n) {
        var positions = method.getPositions();
        for (int i = 0; i < positions.size(); i++) {
            if (positions.valueAt(i).instruction() instanceof SingleReferenceInstruction s
                    && s.getReference1() instanceof MethodId id && wanted.contains(id) && n-- == 0) {
                return positions.valueAt(i);
            }
        }
        throw new IllegalStateException("a call was lost in the rewrite to modern instructions");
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
        Deque<Register> todo = new ArrayDeque<>(method.value_sources(name));
        Set<Register> done = new HashSet<>();
        while (!todo.isEmpty()) {
            Register source = todo.poll();
            if (!done.add(source)) {
                continue;
            }
            if (source.isZeroOrNull()) {
                unresolved.add("null");
            } else if (source.isUndefined() || source.getSource().isParameter()) {
                unresolved.add("a parameter");
            } else {
                Position from = method.getPositions().get(source.getSource().address());
                if (from.opcode() == Opcode.CHECK_CAST) {
                    // the cast value is the value before the cast
                    Register before = from.before().at(((InstructionN1c) from.<Instruction>instruction()).getRegister1());
                    todo.addAll(method.value_sources(before));
                    continue;
                }
                if (from.opcode() == Opcode.MOVE_RESULT_OBJECT && from.index() > 0) {
                    from = method.getPositions().valueAt(from.index() - 1); // the call it is the result of
                }
                Instruction by = from.instruction();
                Object ref = by instanceof SingleReferenceInstruction s ? s.getReference1() : null;
                if (ref instanceof String constant) {
                    names.add(constant);
                } else {
                    unresolved.add(ref == null ? by.getName() : by.getName() + " " + XrefsCommand.show(ref));
                }
            }
        }
    }
}
