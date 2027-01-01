package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.Opcode;
import com.v7878.dex.analysis.ClassPath;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.immutable.bytecode.Instruction;
import com.v7878.dex.immutable.bytecode.InstructionN1c;
import com.v7878.dex.immutable.bytecode.InstructionN1i;
import com.v7878.dex.immutable.bytecode.InstructionN1x;
import com.v7878.dex.immutable.bytecode.InstructionNrc;
import com.v7878.dex.immutable.bytecode.InstructionNv5c;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.dottedName;

/**
 * DXF-4, the hierarchy subcommand: a class's superclasses and interfaces, the classes below it and,
 * for an interface, the classes that implement it, across every dex of the input. With --method it
 * lists each class in that result that declares the method and says whether the body is trivial.
 */
final class HierarchyCommand {

    private static final int STATIC = 0x8;

    private HierarchyCommand() {
    }

    /** Every class of the input by type, the first definition winning as it does at run time. */
    private record Classes(Map<TypeId, ClassDef> byType, Map<TypeId, String> dex, int unreadable) {
    }

    static Map<String, Object> hierarchy(String input, String classArg, String method, String descriptor,
                                         boolean trivialThrow, int limit, Integer apiOverride, String era) {
        List<Object> skipped = new ArrayList<>();
        List<DexUnit> units = load(input, apiOverride, era, false, skipped);
        Classes all = index(units);
        String want = dottedName(classArg);
        ClassDef target = null;
        for (ClassDef c : all.byType().values()) {
            if (c.getType().getName().equals(want)) {
                target = c;
                break;
            }
        }
        // a class the input only refers to (a framework class) still has subclasses and implementers here
        TypeId type = target != null ? target.getType() : TypeId.of("L" + want.replace('.', '/') + ";");
        Boolean isInterface = target != null ? Boolean.valueOf(target.isInterface()) : referencedAs(all, type);
        ClassPath cp = new ClassPath(all.byType()::get);
        Map<String, Object> out = Json.obj("input", input, "class", want, "interface", isInterface);
        if (target == null) {
            // nothing implementing a framework interface is an answer, not a mistake: a scan asks on every APK
            out.put("external", true);
            out.put("note", isInterface == null
                    ? "the class is not in the input and no class in it extends or implements it"
                    : "the class is not in the input: its superclasses and interfaces are not known, "
                    + "the classes below it are");
        } else if (all.dex().get(type) != null) {
            out.put("dex", all.dex().get(type));
        }

        // up: the superclass chain until the input's classes end, then the interfaces of the whole chain
        List<Object> supers = new ArrayList<>();
        List<ClassDef> chain = new ArrayList<>();
        if (target != null) {
            chain.add(target);
        }
        Set<TypeId> seen = new HashSet<>(Set.of(type));
        for (TypeId up = target == null ? null : target.getSuperclass(); up != null && seen.add(up); ) {
            ClassDef def = cp.resolveClass(up);
            Map<String, Object> row = row(all, up);
            supers.add(row);
            if (def == null) {
                row.put("external", true);
                break;
            }
            chain.add(def);
            up = def.getSuperclass();
        }
        out.put("superclasses", supers);
        out.put("interfaces", interfaces(all, chain));

        // down: the classes that extend it, with how many steps below it they are
        Map<TypeId, List<ClassDef>> children = new HashMap<>();
        for (ClassDef c : all.byType().values()) {
            if (c.getSuperclass() != null) {
                children.computeIfAbsent(c.getSuperclass(), k -> new ArrayList<>()).add(c);
            }
        }
        Map<ClassDef, Integer> below = below(type, children);
        List<Map<String, Object>> subclasses = new ArrayList<>();
        below.forEach((c, depth) -> {
            Map<String, Object> row = row(all, c.getType());
            row.put("depth", depth);
            subclasses.add(row);
        });
        boolean truncated = putCapped(out, "subclasses", subclasses, limit);

        List<ClassDef> related = new ArrayList<>(chain);
        related.addAll(below.keySet());
        if (Boolean.TRUE.equals(isInterface)) {
            List<Map<String, Object>> implementers = new ArrayList<>();
            for (Map.Entry<ClassDef, String> e : implementers(all, type, children).entrySet()) {
                Map<String, Object> row = row(all, e.getKey().getType());
                if (e.getValue() == null) {
                    row.put("direct", true);
                } else {
                    row.put("direct", false);
                    row.put("via", e.getValue());
                }
                implementers.add(row);
                related.add(e.getKey());
            }
            truncated |= putCapped(out, "implementers", implementers, limit);
        }
        if (method != null) {
            List<Map<String, Object>> overrides = new ArrayList<>();
            Set<ClassDef> done = new LinkedHashSet<>(related);
            for (ClassDef c : done) {
                for (MethodDef m : c.getMethods()) {
                    if (!m.getName().equals(method)
                            || descriptor != null && !m.getProto().getDescriptor().equals(descriptor)) {
                        continue;
                    }
                    Map<String, Object> row = row(all, c.getType());
                    row.put("method", m.getName());
                    row.put("descriptor", m.getProto().getDescriptor());
                    row.put("flags", AccessFlag.formatAccessFlagsForMethod(m.getAccessFlags()));
                    if (m.getImplementation() == null) {
                        row.put("trivial", false);
                        row.put("no_code", true);
                    } else {
                        String why = trivial(m, trivialThrow);
                        row.put("trivial", why != null);
                        if (why != null) {
                            row.put("trivial_reason", why);
                        }
                    }
                    overrides.add(row);
                }
            }
            truncated |= putCapped(out, "overrides", overrides, limit);
        }
        out.put("limit", limit);
        out.put("truncated", truncated);
        out.put("dexes_scanned", units.size());
        out.put("classes_scanned", all.byType().size());
        XrefsCommand.report(out, all.unreadable(), skipped);
        return out;
    }

    private static Classes index(List<DexUnit> units) {
        Map<TypeId, ClassDef> byType = new LinkedHashMap<>();
        Map<TypeId, String> dex = new HashMap<>();
        int unreadable = 0;
        for (DexUnit unit : units) {
            unreadable += CodeWalk.classes(unit.rr().cache(), c -> {
                if (byType.putIfAbsent(c.getType(), c) == null && unit.dex() != null) {
                    dex.put(c.getType(), unit.dex());
                }
            });
        }
        return new Classes(byType, dex, unreadable);
    }

    private static Map<String, Object> row(Classes all, TypeId type) {
        Map<String, Object> row = Json.obj("class", type.getName());
        if (all.dex().get(type) != null) {
            row.put("dex", all.dex().get(type));
        }
        return row;
    }

    /** The interfaces of every class in *chain* and the interfaces those extend, each once. */
    private static List<Object> interfaces(Classes all, List<ClassDef> chain) {
        List<Object> out = new ArrayList<>();
        Set<TypeId> seen = new HashSet<>();
        ArrayDeque<TypeId> todo = new ArrayDeque<>();
        for (ClassDef c : chain) {
            todo.addAll(c.getInterfaces());
        }
        while (!todo.isEmpty()) {
            TypeId t = todo.poll();
            if (!seen.add(t)) {
                continue;
            }
            Map<String, Object> row = row(all, t);
            ClassDef def = all.byType().get(t);
            if (def == null) {
                row.put("external", true);
            } else {
                todo.addAll(def.getInterfaces());
            }
            out.add(row);
        }
        return out;
    }

    /** Whether the input uses *type* as an interface (true), a superclass (false) or neither (null). */
    private static Boolean referencedAs(Classes all, TypeId type) {
        Boolean out = null;
        for (ClassDef c : all.byType().values()) {
            if (c.getInterfaces().contains(type)) {
                return true;
            }
            if (type.equals(c.getSuperclass())) {
                out = false;
            }
        }
        return out;
    }

    /** The classes below *top* by superclass, breadth first, with their distance from it. */
    private static Map<ClassDef, Integer> below(TypeId top, Map<TypeId, List<ClassDef>> children) {
        Map<ClassDef, Integer> out = new LinkedHashMap<>();
        ArrayDeque<TypeId> todo = new ArrayDeque<>(List.of(top));
        Map<TypeId, Integer> depth = new HashMap<>(Map.of(top, 0));
        while (!todo.isEmpty()) {
            TypeId t = todo.poll();
            for (ClassDef child : children.getOrDefault(t, List.of())) {
                if (!depth.containsKey(child.getType())) {
                    depth.put(child.getType(), depth.get(t) + 1);
                    out.put(child, depth.get(child.getType()));
                    todo.add(child.getType());
                }
            }
        }
        return out;
    }

    /**
     * The classes that implement *iface*: those naming it, or an interface that extends it, are
     * direct (value null); their subclasses implement it through that class (value: its name).
     */
    private static Map<ClassDef, String> implementers(Classes all, TypeId iface,
                                                      Map<TypeId, List<ClassDef>> children) {
        Set<TypeId> family = new HashSet<>(Set.of(iface));
        for (boolean grew = true; grew; ) {
            grew = false;
            for (ClassDef c : all.byType().values()) {
                if (c.isInterface() && !family.contains(c.getType())
                        && c.getInterfaces().stream().anyMatch(family::contains)) {
                    grew = family.add(c.getType());
                }
            }
        }
        Map<ClassDef, String> out = new LinkedHashMap<>();
        for (ClassDef c : all.byType().values()) {
            if (!c.isInterface() && c.getInterfaces().stream().anyMatch(family::contains)) {
                out.put(c, null);
            }
        }
        for (ClassDef direct : new ArrayList<>(out.keySet())) {
            for (ClassDef sub : below(direct.getType(), children).keySet()) {
                out.putIfAbsent(sub, direct.getType().getName());
            }
        }
        return out;
    }

    private static boolean putCapped(Map<String, Object> out, String key, List<Map<String, Object>> rows,
                                     int limit) {
        out.put(key, rows.size() > limit ? rows.subList(0, limit) : rows);
        out.put(key + "_total", rows.size());
        return rows.size() > limit;
    }

    /**
     * Why *m*'s body is trivial, or null when it is not. Debug info is not an instruction and nop is
     * skipped; what is left must be one of: return-void; const/4 vX 0|1 then return vX; const/4 vX 0
     * then return-object vX; return, return-wide or return-object of a parameter register; with
     * *allowThrow*, new-instance vX T, optional constants into other registers, invoke-direct of
     * T.&lt;init&gt; on vX, throw vX.
     */
    static String trivial(MethodDef m, boolean allowThrow) {
        List<Instruction> code = new ArrayList<>();
        for (Instruction ins : m.getImplementation().getInstructions()) {
            if (ins.getOpcode() != Opcode.NOP) {
                code.add(ins);
            }
        }
        int ins = (m.getAccessFlags() & STATIC) != 0 ? 0 : 1;
        for (TypeId p : m.getProto().getParameterTypes()) {
            ins += p.getRegisterCount();
        }
        int firstParam = m.getImplementation().getRegisterCount() - ins;
        if (code.size() == 1) {
            Instruction only = code.get(0);
            Opcode op = only.getOpcode();
            if (op == Opcode.RETURN_VOID || op == Opcode.RETURN_VOID_NO_BARRIER || op == Opcode.RETURN_VOID_BARRIER) {
                return "return-void";
            }
            if ((op == Opcode.RETURN || op == Opcode.RETURN_WIDE || op == Opcode.RETURN_OBJECT)
                    && only instanceof InstructionN1x r && r.getRegister1() >= firstParam) {
                int n = r.getRegister1() - firstParam;
                return "returns p" + n + ((m.getAccessFlags() & STATIC) == 0 && n == 0 ? " (this)" : "");
            }
            return null;
        }
        if (code.size() == 2 && code.get(0).getOpcode() == Opcode.CONST_4
                && code.get(0) instanceof InstructionN1i c && code.get(1) instanceof InstructionN1x r
                && r.getRegister1() == c.getRegister1()) {
            if (code.get(1).getOpcode() == Opcode.RETURN && (c.getLiteral() == 0 || c.getLiteral() == 1)) {
                return "returns " + c.getLiteral();
            }
            if (code.get(1).getOpcode() == Opcode.RETURN_OBJECT && c.getLiteral() == 0) {
                return "returns null";
            }
            return null;
        }
        if (allowThrow && code.size() >= 3) {
            return throwsNew(code);
        }
        return null;
    }

    private static String throwsNew(List<Instruction> code) {
        if (code.get(0).getOpcode() != Opcode.NEW_INSTANCE || !(code.get(0) instanceof InstructionN1c made)
                || !(made.getReference1() instanceof TypeId type)) {
            return null;
        }
        int reg = made.getRegister1();
        Instruction last = code.get(code.size() - 1);
        if (last.getOpcode() != Opcode.THROW || !(last instanceof InstructionN1x t) || t.getRegister1() != reg) {
            return null;
        }
        Instruction init = code.get(code.size() - 2);
        Object ref;
        int receiver;
        if (init instanceof InstructionNv5c v && init.getOpcode() == Opcode.INVOKE_DIRECT) {
            ref = v.getReference1();
            receiver = v.getRegisterCount() > 0 ? v.getRegister1() : -1;
        } else if (init instanceof InstructionNrc r && init.getOpcode() == Opcode.INVOKE_DIRECT_RANGE) {
            ref = r.getReference1();
            receiver = r.getRegisterCount() > 0 ? r.getStartRegister() : -1;
        } else {
            return null;
        }
        if (!(ref instanceof MethodId ctor) || !ctor.getName().equals("<init>")
                || !ctor.getDeclaringClass().equals(type) || receiver != reg) {
            return null;
        }
        for (Instruction between : code.subList(1, code.size() - 2)) {
            Opcode op = between.getOpcode();
            boolean constant = op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO
                    || op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST;
            if (!constant || between instanceof com.v7878.dex.immutable.bytecode.iface.OneRegisterInstruction o
                    && o.getRegister1() == reg) {
                return null;
            }
        }
        return "throws new " + type.getName();
    }
}
