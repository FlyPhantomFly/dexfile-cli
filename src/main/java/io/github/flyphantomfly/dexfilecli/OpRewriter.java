package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.ReferenceType;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.FieldDef;
import com.v7878.dex.immutable.FieldId;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.rewriter.DexRewriter;
import com.v7878.dex.smali.SmaliIO;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

final class OpRewriter extends DexRewriter {
    private final List<Map<String, Object>> ops;
    // F-16: matched counts per OP INDEX (the map keyed by op TYPE made
    // two same-type ops share one count — the second of two
    // replace-const-string ops could never report 0). Identity keys:
    // every bump site iterates the same Map instances held in `ops`.
    // F-46: it really is an IdentityHashMap now. It was a HashMap, which
    // compares the op maps by CONTENT, so two ops with the same fields
    // shared one counter and the second (which can never find anything,
    // the first already rewrote it) reported matched 1.
    final Map<Map<String, Object>, Integer> matchedByOp = new IdentityHashMap<>();
    /** F-49: per op, the signatures of same-named methods its .method header did not select. */
    final Map<Map<String, Object>, List<String>> leftAlone = new IdentityHashMap<>();
    /** op identity → index in ops (F-16). */
    private final Map<Map<String, Object>, Integer> opIndexOf = new IdentityHashMap<>();
    /** class rename map: old dotted name → new dotted name (C1). */
    private final Map<String, String> classRenames = new LinkedHashMap<>();

    /** The dotted names of the classes the input defines. */
    private final Set<String> inputClasses = new HashSet<>();

    OpRewriter(List<Map<String, Object>> ops, List<ClassDef> classes) {
        this.ops = ops;
        for (ClassDef cls : classes) {
            inputClasses.add(cls.getType().getName());
        }
        for (int i = 0; i < ops.size(); i++) {
            opIndexOf.put(ops.get(i), i);
        }
        for (Map<String, Object> op : ops) {
            if ("rename".equals(op.get("op")) && "class".equals(op.get("target"))) {
                String from = String.valueOf(op.get("class"));
                String to = String.valueOf(op.get("new_name"));
                String other = classRenames.putIfAbsent(from, to);
                if (other != null && !other.equals(to)) {
                    throw new UsageException("two rename ops give class '" + from
                            + "' different names: '" + other + "' and '" + to + "'");
                }
            }
        }
        refuseCollisions(classes);
    }

    /**
     * A rename onto a name that is taken wrote a dex with two classes of one
     * name, or silently dropped one of two members (the member sets keep the
     * first), both with rc 0. Names swapped or freed in the same pass are fine.
     */
    private void refuseCollisions(List<ClassDef> classes) {
        Map<String, String> taken = new HashMap<>();
        for (ClassDef cls : classes) {
            String from = cls.getType().getName();
            String other = taken.putIfAbsent(retargetClass(from), from);
            if (other != null && !other.equals(from)) {
                throw new UsageException("rename would give two classes the name '"
                        + retargetClass(from) + "': '" + other + "' and '" + from + "'");
            }
            Set<String> methods = new HashSet<>();
            for (MethodDef m : cls.getMethods()) {
                String sig = renamedMember("method", from, m.getName()) + m.getProto().getDescriptor();
                if (!methods.add(sig)) {
                    throw new UsageException("rename would give class '" + from
                            + "' two methods '" + sig + "'");
                }
            }
            Set<String> fields = new HashSet<>();
            for (FieldDef f : cls.getFields()) {
                String sig = renamedMember("field", from, f.getName()) + ":" + f.getType().getDescriptor();
                if (!fields.add(sig)) {
                    throw new UsageException("rename would give class '" + from
                            + "' two fields '" + sig + "'");
                }
            }
        }
    }

    /** The name member *name* of class *owner* has after this pass's renames. */
    private String renamedMember(String target, String owner, String name) {
        String out = name;
        for (Map<String, Object> op : opsOf("rename")) {
            if (target.equals(op.get("target")) && classHit(op, owner) && matches(op, "name", name)) {
                out = String.valueOf(op.get("new_name"));
            }
        }
        return out;
    }

    /**
     * Does the op name class *owner* (as the input has it)? Its name after this
     * pass's class rename works too, unless the input has another class there.
     */
    private boolean classHit(Map<String, Object> op, String owner) {
        if (matches(op, "class", owner)) {
            return true;
        }
        String renamed = classRenames.get(owner);
        return renamed != null && !inputClasses.contains(renamed) && matches(op, "class", renamed);
    }

    /** C1: the renamed class for *name*, or *name* when no rename hit it. */
    private String retargetClass(String name) {
        // One step, like every type reference: all renames of a pass apply to
        // the names the input has. Following the chain looped forever on a
        // swap and sent A's callers to C for A->B, B->C.
        return classRenames.getOrDefault(name, name);
    }

    /** The descriptor form of retargetClass: Lcom/poc/B; → Lcom/poc/B2;. */
    private TypeId retargetClass(TypeId type) {
        if (type.isArray()) { // an enum's values() calls [Lcom/poc/B;->clone()
            TypeId element = type.baseType();
            return retargetClass(element).array(type.getArrayDepth());
        }
        String renamed = retargetClass(type.getName());
        return renamed.equals(type.getName()) ? type : TypeId.ofName(renamed);
    }

    /** F-16: one match counts for the op that produced it, by index. */
    private void bump(Map<String, Object> op) {
        Integer idx = opIndexOf.get(op);
        if (idx != null) {
            matchedByOp.merge(op, 1, Integer::sum);
        }
    }

    private boolean matches(Map<String, Object> op, String key, String expected) {
        return op.containsKey(key) && expected != null && expected.equals(op.get(key));
    }

    private List<Map<String, Object>> opsOf(String type) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (Map<String, Object> op : ops) {
            if (type.equals(op.get("op"))) {
                out.add(op);
            }
        }
        return out;
    }

    @Override
    public Object rewriteReference(ReferenceType type, Object value) {
        Object result = super.rewriteReference(type, value);
        if (type == ReferenceType.STRING) {
            for (Map<String, Object> op : opsOf("replace-const-string")) {
                String old = String.valueOf(op.get("old"));
                if (old.equals(result)) {
                    result = String.valueOf(op.get("new"));
                    bump(op);
                }
            }
        }
        return result;
    }

    @Override
    public TypeId rewriteTypeId(TypeId value) {
        // F-17: array types carry the class name in their element —
        // strip the dimensions, rename the element type, re-wrap. The
        // exact-name match still applies (an element is renamed only
        // when its own name is the op's class), and primitive arrays
        // match nothing. Every type-id occurrence reaches this hook:
        // field types, proto params/returns, annotations, const-class,
        // check-cast, new-instance, instance-of, new-array.
        // A StartLocal debug item may have no type (see StartLocal.of);
        // its name and signature are passed through by DexRewriter, but
        // the type reaches this hook and must stay null.
        if (value == null) {
            return null;
        }
        if (value.isArray()) {
            String elementDescriptor = value.getDescriptor()
                    .substring(value.getArrayDepth());
            if (elementDescriptor.startsWith("L")) {
                TypeId element = TypeId.of(elementDescriptor);
                TypeId renamedElement = renamedPlain(element);
                if (!renamedElement.equals(element)) {
                    return renamedElement.array(value.getArrayDepth());
                }
            }
            return value;
        }
        return renamedPlain(value);
    }

    private TypeId renamedPlain(TypeId value) {
        TypeId result = value;
        for (Map<String, Object> op : opsOf("rename")) {
            if ("class".equals(op.get("target")) && matches(op, "class", value.getName())) {
                result = TypeId.ofName(String.valueOf(op.get("new_name")));
                bump(op);
            }
        }
        return result;
    }

    @Override
    public MethodId rewriteMethodId(MethodId value) {
        MethodId result = value;
        // the parameter and return types follow class renames like the
        // definition's do, or the call no longer matches it
        ProtoId proto = rewriteProtoId(value.getProto());
        for (Map<String, Object> op : opsOf("rename")) {
            if ("method".equals(op.get("target"))
                    && classHit(op, value.getDeclaringClass().getName())
                    && matches(op, "name", value.getName())) {
                // C1: the declaring class must be the RENAMED class, or the
                // call site points at a class that no longer exists
                result = MethodId.of(retargetClass(value.getDeclaringClass()),
                        String.valueOf(op.get("new_name")), proto);
                bump(op);
            }
        }
        for (Map<String, Object> op : opsOf("retarget-invoke")) {
            if (classHit(op, value.getDeclaringClass().getName())
                    && matches(op, "name", value.getName())) {
                // retarget-invoke's to_class resolves through class renames too
                result = MethodId.of(retargetClass(
                        TypeId.ofName(String.valueOf(op.get("to_class")))),
                        value.getName(), proto);
                bump(op);
            }
        }
        if (result == value) {
            // no rename op hit this id — still retarget the declaring class
            // so a class rename keeps every call site pointing at the new class
            TypeId retargeted = retargetClass(value.getDeclaringClass());
            result = MethodId.of(retargeted, value.getName(), proto);
        }
        return result;
    }

    @Override
    public FieldId rewriteFieldId(FieldId value) {
        FieldId result = value;
        TypeId type = rewriteTypeId(value.getType());
        for (Map<String, Object> op : opsOf("rename")) {
            if ("field".equals(op.get("target"))
                    && classHit(op, value.getDeclaringClass().getName())
                    && matches(op, "name", value.getName())) {
                // C1: the declaring class must be the RENAMED class
                result = FieldId.of(retargetClass(value.getDeclaringClass()),
                        String.valueOf(op.get("new_name")), type);
                bump(op);
            }
        }
        if (result == value) {
            TypeId retargeted = retargetClass(value.getDeclaringClass());
            result = FieldId.of(retargeted, value.getName(), type);
        }
        return result;
    }

    @Override
    public MethodDef rewriteMethodDef(MethodDef value) {
        MethodDef result = super.rewriteMethodDef(value);
        // C1: the DEFINITION must be renamed too — rewriteMethodId only
        // touches the id tables, leaving the method's own name behind
        // (reproduced: outline com.poc.B2 still showed foo after matched:3)
        String originalClass = currentClass.get();
        for (Map<String, Object> op : opsOf("rename")) {
            if ("method".equals(op.get("target"))
                    && classHit(op, originalClass)
                    && matches(op, "name", value.getName())) {
                result = MethodDef.unchecked(String.valueOf(op.get("new_name")),
                        result.getReturnType(), result.getParameters(), result.getAccessFlags(),
                        result.getHiddenApiFlags(), result.getImplementation(),
                        result.getAnnotations());
                bump(op);
            }
        }
        for (Map<String, Object> op : opsOf("flip-flags")) {
            if (op.containsKey("method") && classHit(op, ownerName())
                    && matches(op, "method", value.getName())) {
                // F-18: fold over result's flags — a second flip op
                // on the same method started from the ORIGINAL flags
                // and undid the first (clear FINAL then set STATIC
                // produced public static final)
                int flags = applyFlags(result.getAccessFlags(), op);
                result = MethodDef.unchecked(result.getName(), result.getReturnType(),
                        result.getParameters(), flags, result.getHiddenApiFlags(),
                        result.getImplementation(), result.getAnnotations());
                bump(op);
            }
        }
        for (Map<String, Object> op : opsOf("replace-method-body")) {
            if (classHit(op, ownerName()) && matches(op, "method", value.getName())) {
                try {
                    String body = String.valueOf(op.get("smali")).strip();
                    // N2: a full ".method … .end method" block is accepted
                    // syntactically, but the vendored Smali cannot parse a
                    // truncated block (reproduced: 'line 4:21: unexpected
                    // end of input') — feed only the inner body to the
                    // synthetic frame below.
                    if (body.startsWith(".method ")) {
                        int headerEnd = body.indexOf('\n');
                        if (headerEnd < 0) {
                            throw new UsageException(
                                    "replace-method-body smali has a .method header "
                                    + "but no body");
                        }
                        // F-49: the header used to be discarded, so a block
                        // written for foo(II)V was installed into foo()V (and
                        // into every other overload named foo) with rc 0 and
                        // matched 1. The header now names the method it
                        // replaces: name and descriptor, as the method has them
                        // before or after this pass's renames. Flags are still
                        // the existing method's (flip-flags changes those).
                        String wanted = headerSignature(body.substring(0, headerEnd));
                        if (wanted == null) {
                            throw new UsageException("replace-method-body smali has a "
                                    + ".method header without a name(params)return "
                                    + "signature: '" + body.substring(0, headerEnd).strip() + "'");
                        }
                        String original = value.getName() + value.getProto().getDescriptor();
                        String current = result.getName() + result.getProto().getDescriptor();
                        if (!wanted.equals(original) && !wanted.equals(current)) {
                            leftAlone.computeIfAbsent(op, k -> new ArrayList<>())
                                    .add(original);
                            continue;
                        }
                        body = body.substring(headerEnd + 1).strip();
                    }
                    if (body.endsWith(".end method")) {
                        body = body.substring(0, body.length()
                                - ".end method".length()).stripTrailing();
                    }
                    if (!body.startsWith(".method ")) {
                        // the vendored Smali (upstream main) parses full methods
                        // only — wrap a bare body fragment in a synthetic frame
                        // (F-15: the frame carries result's name/proto so a
                        // rename op in the same pass survives)
                        body = ".method public synthetic " + result.getName()
                                + result.getProto().getDescriptor() + "\n"
                                + body + "\n.end method";
                    }
                    MethodDef parsed = SmaliIO.parseMethod(body);
                    // N3: the frame's access flags are scaffolding — the flags
                    // accumulated by the earlier ops in THIS pass (result)
                    // are what survive: building from value's flags made the
                    // README's own flip-NATIVE+replace-body pair write a
                    // native method WITH code (a dex the reader refuses).
                    // Changing flags is flip-flags' job; hidden-API flags and
                    // the smali-inexpressible metadata come from result too
                    // (F-19: the parsed frame's empty parameter list used to
                    // drop parameter names and parameter annotations).
                    result = MethodDef.unchecked(result.getName(), result.getReturnType(),
                            result.getParameters(), result.getAccessFlags(),
                            result.getHiddenApiFlags(), parsed.getImplementation(),
                            result.getAnnotations());
                    bump(op);
                } catch (RuntimeException e) {
                    throw new UsageException("replace-method-body smali parse failed for '"
                            + value.getName() + "': " + e.getMessage());
                }
            }
        }
        return result;
    }

    @Override
    public FieldDef rewriteFieldDef(FieldDef value) {
        FieldDef result = super.rewriteFieldDef(value);
        // C1: the DEFINITION must be renamed too
        String originalClass = currentClass.get();
        for (Map<String, Object> op : opsOf("rename")) {
            if ("field".equals(op.get("target"))
                    && classHit(op, originalClass)
                    && matches(op, "name", value.getName())) {
                result = FieldDef.of(String.valueOf(op.get("new_name")), result.getType(),
                        result.getAccessFlags(), result.getHiddenApiFlags(),
                        result.getInitialValue(), result.getAnnotations());
                bump(op);
            }
        }
        for (Map<String, Object> op : opsOf("flip-flags")) {
            if (op.containsKey("field") && classHit(op, ownerName())
                    && matches(op, "field", value.getName())) {
                // F-18: fold over result's flags — starting from
                // value's made the second op on the same field undo
                // the first
                int flags = applyFlags(result.getAccessFlags(), op);
                result = FieldDef.of(result.getName(), result.getType(), flags,
                        result.getHiddenApiFlags(), result.getInitialValue(),
                        result.getAnnotations());
                bump(op);
            }
        }
        return result;
    }

    private final ThreadLocal<String> currentClass = ThreadLocal.withInitial(() -> "");

    @Override
    public ClassDef rewriteClassDef(ClassDef value) {
        currentClass.set(value.getType().getName());
        ClassDef result = super.rewriteClassDef(value);
        for (Map<String, Object> op : opsOf("flip-flags")) {
            if (!op.containsKey("method") && !op.containsKey("field")
                    && classHit(op, value.getType().getName())) {
                // F-18: fold over result's flags — two class-level
                // ops used to keep only the last one
                int flags = applyFlags(result.getAccessFlags(), op);
                result = ClassDef.of(result.getType(), flags, result.getSuperclass(),
                        result.getInterfaces(), result.getSourceFile(), result.getFields(),
                        result.getMethods(), result.getAnnotations());
                bump(op);
            }
        }
        return result;
    }

    private String ownerName() {
        return currentClass.get();
    }

    /**
     * F-49: the {@code name(params)return} token of a smali
     * {@code .method <flags> name(params)return} line, or null when the line has none.
     */
    private static String headerSignature(String headerLine) {
        String line = headerLine;
        int comment = line.indexOf('#');
        if (comment >= 0) {
            line = line.substring(0, comment);
        }
        String[] words = line.strip().split("\\s+");
        String last = words[words.length - 1];
        int open = last.indexOf('(');
        return open > 0 && last.indexOf(')') > open ? last : null;
    }

    private int applyFlags(int current, Map<String, Object> op) {
        int flags = current;
        Object set = op.get("set");
        if (set instanceof List<?> list) {
            for (Object f : list) {
                flags |= flagValue(String.valueOf(f));
            }
        }
        Object clear = op.get("clear");
        if (clear instanceof List<?> list) {
            for (Object f : list) {
                flags &= ~flagValue(String.valueOf(f));
            }
        }
        return flags;
    }

    private static int flagValue(String name) {
        try {
            if (name.toLowerCase(Locale.ROOT).startsWith("0x")) {
                return (int) Long.parseLong(name.substring(2), 16);
            }
            return switch (name.toUpperCase(Locale.ROOT)) {
                case "PUBLIC" -> 0x1;
                case "PRIVATE" -> 0x2;
                case "PROTECTED" -> 0x4;
                case "STATIC" -> 0x8;
                case "FINAL" -> 0x10;
                case "SYNCHRONIZED" -> 0x20;
                case "VOLATILE", "BRIDGE" -> 0x40;
                case "TRANSIENT", "VARARGS" -> 0x80;
                case "NATIVE" -> 0x100;
                case "INTERFACE" -> 0x200;
                case "ABSTRACT" -> 0x400;
                case "STRICT" -> 0x800;
                case "SYNTHETIC" -> 0x1000;
                case "ANNOTATION" -> 0x2000;
                case "ENUM" -> 0x4000;
                case "CONSTRUCTOR" -> 0x10000;
                case "DECLARED_SYNCHRONIZED" -> 0x20000;
                default -> throw new UsageException("unknown access flag '" + name
                        + "' (use a standard dex flag name or a 0x… hex value)");
            };
        } catch (NumberFormatException e) {
            throw new UsageException("bad hex flag value '" + name + "'");
        }
    }

}
