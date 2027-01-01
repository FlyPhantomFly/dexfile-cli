package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.Opcode;
import com.v7878.dex.analysis.AnalysisOptions;
import com.v7878.dex.analysis.AnalyzedMethod;
import com.v7878.dex.analysis.Position;
import com.v7878.dex.analysis.Register;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.bytecode.Instruction;
import com.v7878.dex.immutable.bytecode.InstructionN1c;
import com.v7878.dex.immutable.bytecode.iface.SingleReferenceInstruction;
import com.v7878.dex.rewriter.LegacyRewriter;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;

/**
 * Where the value in a register at a call comes from, inside one method: the walk xrefs --reflections
 * and xrefs --args share. It follows moves, check-casts and branch merges back to the instructions
 * that made the value; it does not look into other methods, fields written elsewhere or string building.
 */
final class ReachingConstants {

    /** More sources than this for one register and the walk stops with a TOO_DEEP leaf. */
    static final int MAX_SOURCES = 256;

    private static final LegacyRewriter LEGACY = new LegacyRewriter();

    private ReachingConstants() {
    }

    /** One place a value comes from. */
    sealed interface Leaf permits Zero, Parameter, Undefined, Made, TooDeep {
    }

    /** const 0 or null: which one depends on the type the value is used as. */
    record Zero() implements Leaf {
    }

    /** A parameter of the method, the receiver included. */
    record Parameter() implements Leaf {
    }

    record Undefined() implements Leaf {
    }

    /**
     * The instruction that made the value. For a move-result it is the call or filled-new-array
     * before it, so *instruction* can be an invoke.
     */
    record Made(Position at) implements Leaf {
        Instruction instruction() {
            return at.instruction();
        }

        Object reference() {
            return at.instruction() instanceof SingleReferenceInstruction s ? s.getReference1() : null;
        }
    }

    record TooDeep() implements Leaf {
    }

    /** The leaves of *value*, each once, in the order the walk meets them. */
    static List<Leaf> leaves(AnalyzedMethod method, Register value) {
        List<Leaf> out = new ArrayList<>();
        Deque<Register> todo = new ArrayDeque<>(method.value_sources(value));
        Set<Register> done = new HashSet<>();
        Set<Object> seen = new HashSet<>();
        while (!todo.isEmpty()) {
            Register source = todo.poll();
            if (!done.add(source)) {
                continue;
            }
            if (done.size() > MAX_SOURCES) {
                out.add(new TooDeep());
                break;
            }
            Leaf leaf;
            if (source.isZeroOrNull()) {
                leaf = new Zero();
            } else if (source.isUndefined()) {
                leaf = new Undefined();
            } else if (source.getSource().isParameter()) {
                leaf = new Parameter();
            } else {
                Position from = method.getPositions().get(source.getSource().address());
                if (from.opcode() == Opcode.CHECK_CAST) {
                    // the cast value is the value before the cast
                    Register before = from.before().at(((InstructionN1c) from.<Instruction>instruction()).getRegister1());
                    todo.addAll(method.value_sources(before));
                    continue;
                }
                Opcode op = from.opcode();
                if ((op == Opcode.MOVE_RESULT_OBJECT || op == Opcode.MOVE_RESULT || op == Opcode.MOVE_RESULT_WIDE)
                        && from.index() > 0) {
                    from = method.getPositions().valueAt(from.index() - 1); // the call it is the result of
                }
                leaf = new Made(from);
            }
            // Zero, Parameter and Undefined carry nothing else: one of each is enough
            if (seen.add(leaf instanceof Made m ? m.at().address() : leaf.getClass())) {
                out.add(leaf);
            }
        }
        return out;
    }

    /** The fill-array-data that fills the array *made* creates, in the same method; null if none does. */
    static Position fill(AnalyzedMethod method, Position made) {
        var positions = method.getPositions();
        for (int i = 0; i < positions.size(); i++) {
            Position p = positions.valueAt(i);
            if (p.opcode() != Opcode.FILL_ARRAY_DATA || !p.isRuntimeReachable()) {
                continue;
            }
            int reg = ((com.v7878.dex.immutable.bytecode.iface.OneRegisterInstruction) p.instruction()).getRegister1();
            for (Register source : method.value_sources(p.before().at(reg))) {
                if (!source.isUndefined() && !source.getSource().isParameter() && !source.isZeroOrNull()
                        && source.getSource().address() == made.address()) {
                    return p;
                }
            }
        }
        return null;
    }

    /**
     * The analysis of each method of one class, made once however many calls the method has, and
     * the position of a call in it. A milestone dex is rewritten to modern instructions first, which
     * may move a call; the calls keep their order, so the n-th matching call is found instead.
     */
    static final class Methods {
        private final ClassDef cls;
        private final boolean legacy;
        private final Predicate<MethodId> wanted;
        private MethodDef of;
        private AnalyzedMethod analyzed;
        private String failure;
        private int call;

        Methods(ClassDef cls, boolean legacy, Predicate<MethodId> wanted) {
            this.cls = cls;
            this.legacy = legacy;
            this.wanted = wanted;
        }

        /** The analysis of *m*, or null with {@link #failure()} saying why it does not analyze. */
        AnalyzedMethod analyze(MethodDef m) {
            if (of != m) {
                of = m;
                analyzed = null;
                failure = null;
                call = 0;
                try {
                    // the analysis knows only the modern instruction set
                    analyzed = AnalyzedMethod.analyze(cls.getType(), legacy ? LEGACY.rewriteMethodDef(m) : m,
                            AnalysisOptions.defaultOptions().withVerification(false));
                } catch (RuntimeException e) {
                    failure = "the method does not analyze: " + e.getMessage();
                }
            }
            return analyzed;
        }

        String failure() {
            return failure;
        }

        /** The position of the call at *offset* of the method last analyzed. */
        Position position(int offset) {
            if (!legacy) {
                return analyzed.getPositions().get(offset);
            }
            var positions = analyzed.getPositions();
            int n = call++;
            for (int i = 0; i < positions.size(); i++) {
                if (positions.valueAt(i).instruction() instanceof SingleReferenceInstruction s
                        && s.getReference1() instanceof MethodId id && wanted.test(id) && n-- == 0) {
                    return positions.valueAt(i);
                }
            }
            throw new IllegalStateException("a call was lost in the rewrite to modern instructions");
        }
    }
}
