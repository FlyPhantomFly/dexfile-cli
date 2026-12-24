package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.DexIO;
import com.v7878.dex.ReferenceType;
import com.v7878.dex.immutable.Annotation;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.FieldDef;
import com.v7878.dex.immutable.FieldId;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.immutable.value.EncodedString;
import com.v7878.dex.immutable.value.EncodedValue;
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

    private final Map<String, List<Map<String, Object>>> opsByType = new HashMap<>();
    private final RenamePlan plan;
    /** The classes and methods the add ops carry. */
    final Map<Map<String, Object>, ClassDef> added = new IdentityHashMap<>();
    private final Map<Map<String, Object>, MethodDef> newMethods = new IdentityHashMap<>();
    /** Per op, the methods and classes it changed something in, by their input names. */
    final Map<Map<String, Object>, Set<String>> affected = new IdentityHashMap<>();
    /** Per replace-const-string op, its matches in code, static values and annotations. */
    final Map<Map<String, Object>, Map<String, Integer>> stringPlaces = new IdentityHashMap<>();
    /** Set by anything that makes the output differ from the input; the caller resets it per dex. */
    boolean changed;
    private String currentMember = "";
    private int inAnnotation;
    private boolean inStaticValue;

    /** The dotted names of the classes the input defines. */
    private final Set<String> inputClasses = new HashSet<>();
    /** Each member reference the pass rewrote, by its key before and after, so a report can follow it. */
    final Map<String, String> rewrittenRefs = new HashMap<>();

    /**
     * Classes this pass renamed, old name to new.
     *
     * <p>Every reference the input held is rewritten with them, so a reference
     * to an old name left in the output came from smali text the pass inserted
     * verbatim — an add-class, add-method or replace-method-body body naming a
     * class the same ops file renamed. That text is not rewritten (the parser
     * sees it after the plan is built), so the patched dex called a class that
     * no longer exists, with rc 0 and no note.
     */
    final Map<String, String> renamedAway = new java.util.TreeMap<>();
    /** The classes the delete-class ops removed. */
    final Set<TypeId> deleted = new HashSet<>();

    /** *inputs* are the dexes *classes* come from: the renames must leave each of their references on its member. */
    OpRewriter(List<Map<String, Object>> ops, List<ClassDef> classes, List<DexIO.DexReaderCache> inputs) {

        for (ClassDef cls : classes) {
            inputClasses.add(cls.getType().getName());
        }
        for (int i = 0; i < ops.size(); i++) {
            opIndexOf.put(ops.get(i), i);
            opsByType.computeIfAbsent(String.valueOf(ops.get(i).get("op")), k -> new ArrayList<>()).add(ops.get(i));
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
        plan = new RenamePlan(classes);
        for (Map<String, Object> op : opsOf("rename")) {
            String target = String.valueOf(op.get("target"));
            for (String owner : "class".equals(target) ? Set.<String>of() : inputClasses) {
                if (classHit(op, owner)) {
                    String name = String.valueOf(op.get("name"));
                    String desc = (String) op.get("descriptor");
                    String to = String.valueOf(op.get("new_name"));
                    if ("method".equals(target)) {
                        plan.addMethod(op, owner, name, desc, to);
                    } else {
                        plan.addField(op, owner, name, desc, to);
                    }
                }
            }
        }
        plan.check(inputs);
        for (Map<String, Object> op : opsOf("add-class")) {
            added.put(op, parse("add-class", () -> SmaliIO.parseClass(String.valueOf(op.get("smali")))));
        }
        for (Map<String, Object> op : opsOf("add-method")) {
            newMethods.put(op, parse("add-method", () -> SmaliIO.parseMethod(String.valueOf(op.get("smali")).strip())));
        }
        refuseCollisions(classes);
    }

    private static <T> T parse(String type, java.util.function.Supplier<T> parser) {
        try {
            return parser.get();
        } catch (RuntimeException e) {
            throw new UsageException(type + " smali parse failed: " + e.getMessage());
        }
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
            if (isDeleted(from)) {
                continue;
            }
            String other = taken.putIfAbsent(retargetClass(from), from);
            if (other != null && !other.equals(from)) {
                throw new UsageException("rename would give two classes the name '"
                        + retargetClass(from) + "': '" + other + "' and '" + from + "'");
            }
            Set<String> methods = new HashSet<>();
            for (MethodDef m : cls.getMethods()) {
                String sig = newName(plan.method(from, m.getName(),
                        m.getProto().getDescriptor()), m.getName()) + m.getProto().getDescriptor();
                if (!methods.add(sig)) {
                    throw new UsageException("rename would give class '" + from
                            + "' two methods '" + sig + "'");
                }
            }
            Set<String> fields = new HashSet<>();
            for (FieldDef f : cls.getFields()) {
                String sig = newName(plan.field(from, f.getName(),
                        f.getType().getDescriptor()), f.getName()) + ":" + f.getType().getDescriptor();
                if (!fields.add(sig)) {
                    throw new UsageException("rename would give class '" + from
                            + "' two fields '" + sig + "'");
                }
            }
        }
        for (ClassDef cls : added.values()) {
            String name = cls.getType().getName();
            String other = taken.putIfAbsent(name, name);
            if (other != null) {
                throw new UsageException("add-class: the input already has a class '" + name + "'");
            }
        }
    }

    private static String newName(RenamePlan.Target target, String name) {
        return target == null ? name : target.newName();
    }

    private boolean isDeleted(String owner) {
        return opsOf("delete-class").stream().anyMatch(op -> classHit(op, owner));
    }

    /** An op's optional descriptor picks one overload. */
    private static boolean descriptorHit(Map<String, Object> op, String descriptor) {
        Object wanted = op.get("descriptor");
        return wanted == null || wanted.equals(descriptor);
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
        String to = classRenames.getOrDefault(name, name);
        changed |= !to.equals(name);
        return to;
    }

    /** The descriptor form of retargetClass: Lcom/poc/B; → Lcom/poc/B2;. */
    private TypeId retargetClass(TypeId type) {
        if (type.isArray()) { // an enum's values() calls [Lcom/poc/B;->clone()
            TypeId element = type.baseType();
            return retargetClass(element).array(type.getArrayDepth());
        }
        String renamed = retargetClass(type.getName());
        return renamed.equals(type.getName()) ? type : classType(renamed);
    }

    /**
     * The type of a class named *name* by a rename or a to_class: always a
     * class, also when the name is a primitive's (TypeId.ofName reads "int" as I).
     */
    private static TypeId classType(String name) {
        return TypeId.of("L" + name.replace('.', '/') + ";");
    }

    /** F-16: one match counts for the op that produced it, by index. */
    private void bump(Map<String, Object> op) {
        Integer idx = opIndexOf.get(op);
        if (idx != null) {
            matchedByOp.merge(op, 1, Integer::sum);
            changed = true;
            String owner = currentClass.get();
            affected.computeIfAbsent(op, k -> new java.util.LinkedHashSet<>())
                    .add(currentMember.isEmpty() ? owner : owner + "->" + currentMember);
        }
    }

    /** Adds what an op did beyond its match count to its result row. */
    void report(Map<String, Object> op, Map<String, Object> row) {
        if (stringPlaces.containsKey(op)) {
            row.put("matched_in", new LinkedHashMap<>(stringPlaces.get(op)));
        }
        if (plan.alsoRenamed.containsKey(op)) {
            row.put("also_renamed", plan.alsoRenamed.get(op));
        }
        if (plan.outside.containsKey(op)) {
            row.put("outside_hierarchy", new ArrayList<>(plan.outside.get(op)));
            row.put("outside_note", "these classes are not in the input: if one of them declares the method, "
                    + "the renamed one no longer overrides it");
        }
    }

    private boolean matches(Map<String, Object> op, String key, String expected) {
        return op.containsKey(key) && expected != null && expected.equals(op.get(key));
    }

    private List<Map<String, Object>> opsOf(String type) {
        return opsByType.getOrDefault(type, List.of());
    }

    @Override
    public Object rewriteReference(ReferenceType type, Object value) {
        Object result = super.rewriteReference(type, value);
        return type == ReferenceType.STRING ? replaceString((String) result, "code") : result;
    }

    private String replaceString(String value, String place) {
        String result = value;
        for (Map<String, Object> op : opsOf("replace-const-string")) {
            if (op.get("old").equals(result)
                    && (!place.equals("annotations") || Boolean.TRUE.equals(op.get("annotations")))) {
                result = String.valueOf(op.get("new"));
                bump(op);
                stringPlaces.computeIfAbsent(op, k -> new java.util.TreeMap<>()).merge(place, 1, Integer::sum);
            }
        }
        return result;
    }

    @Override
    public EncodedValue rewriteEncodedValue(EncodedValue value) {
        if (value instanceof EncodedString s) {
            // a call site's own arguments are code; a static field's initial value never was one of its uses
            return EncodedString.of(replaceString(s.getValue(),
                    inAnnotation > 0 ? "annotations" : inStaticValue ? "static_values" : "code"));
        }
        return super.rewriteEncodedValue(value);
    }

    @Override
    public Annotation rewriteAnnotation(Annotation value) {
        inAnnotation++;
        try {
            return super.rewriteAnnotation(value);
        } finally {
            inAnnotation--;
        }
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
                result = classType(String.valueOf(op.get("new_name")));
                renamedAway.put(value.getName(), result.getName());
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
        String owner = value.getDeclaringClass().getName();
        RenamePlan.Target renamed = plan.method(owner, value.getName(), value.getProto().getDescriptor());
        if (renamed != null) {
            // C1: the declaring class must be the RENAMED class, or the
            // call site points at a class that no longer exists
            result = MethodId.of(retargetClass(value.getDeclaringClass()), renamed.newName(), proto);
            bump(renamed.op());
        }
        for (Map<String, Object> op : opsOf("rename")) {
            // the class is in another dex: only the name the reference gives is known
            if ("method".equals(op.get("target")) && !plan.defines(owner) && classHit(op, owner)
                    && matches(op, "name", value.getName())
                    && descriptorHit(op, value.getProto().getDescriptor())) {
                result = MethodId.of(retargetClass(value.getDeclaringClass()),
                        String.valueOf(op.get("new_name")), proto);
                bump(op);
            }
        }
        for (Map<String, Object> op : opsOf("retarget-invoke")) {
            if (classHit(op, value.getDeclaringClass().getName())
                    && matches(op, "name", value.getName())
                    && descriptorHit(op, value.getProto().getDescriptor())) {
                // retarget-invoke's to_class resolves through class renames too
                result = MethodId.of(retargetClass(classType(String.valueOf(op.get("to_class")))),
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
        rewrittenRefs.put(References.key(value), References.key(result));
        return result;
    }

    @Override
    public FieldId rewriteFieldId(FieldId value) {
        FieldId result = value;
        TypeId type = rewriteTypeId(value.getType());
        String owner = value.getDeclaringClass().getName();
        RenamePlan.Target renamed = plan.field(owner, value.getName(), value.getType().getDescriptor());
        if (renamed != null) {
            // C1: the declaring class must be the RENAMED class
            result = FieldId.of(retargetClass(value.getDeclaringClass()), renamed.newName(), type);
            bump(renamed.op());
        }
        for (Map<String, Object> op : opsOf("rename")) {
            if ("field".equals(op.get("target")) && !plan.defines(owner) && classHit(op, owner)
                    && matches(op, "name", value.getName())
                    && descriptorHit(op, value.getType().getDescriptor())) {
                result = FieldId.of(retargetClass(value.getDeclaringClass()),
                        String.valueOf(op.get("new_name")), type);
                bump(op);
            }
        }
        if (result == value) {
            TypeId retargeted = retargetClass(value.getDeclaringClass());
            result = FieldId.of(retargeted, value.getName(), type);
        }
        rewrittenRefs.put(References.key(value), References.key(result));
        return result;
    }

    @Override
    public MethodDef rewriteMethodDef(MethodDef value) {
        currentMember = CodeWalk.signature(value);
        try {
            return rewriteMethod(value);
        } finally {
            currentMember = "";
        }
    }

    private MethodDef rewriteMethod(MethodDef value) {
        MethodDef result = super.rewriteMethodDef(value);
        // C1: the DEFINITION must be renamed too — rewriteMethodId only
        // touches the id tables, leaving the method's own name behind
        // (reproduced: outline com.poc.B2 still showed foo after matched:3)
        String originalClass = currentClass.get();
        String descriptor = value.getProto().getDescriptor();
        RenamePlan.Target renamed = plan.method(originalClass, value.getName(), descriptor);
        if (renamed != null) {
            result = MethodDef.unchecked(renamed.newName(),
                    result.getReturnType(), result.getParameters(), result.getAccessFlags(),
                    result.getHiddenApiFlags(), result.getImplementation(),
                    result.getAnnotations());
            bump(renamed.op());
        }
        for (Map<String, Object> op : opsOf("flip-flags")) {
            if (op.containsKey("method") && classHit(op, ownerName())
                    && matches(op, "method", value.getName()) && descriptorHit(op, descriptor)) {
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
            if (classHit(op, ownerName()) && matches(op, "method", value.getName())
                    && descriptorHit(op, descriptor)) {
                try {
                    String body = dropLeadingComments(String.valueOf(op.get("smali")).strip());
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
                        // rename op in the same pass survives). The frame numbers
                        // the p registers: a static method has no `this`, so its
                        // first parameter is p0.
                        body = ".method public " + (isStatic(result) ? "static " : "") + "synthetic "
                                + result.getName() + result.getProto().getDescriptor() + "\n"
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
        for (Map<String, Object> op : opsOf("return-constant")) {
            if (classHit(op, ownerName()) && matches(op, "method", value.getName())
                    && descriptorHit(op, descriptor)) {
                result = ConstantBody.apply(result, op);
                bump(op);
            }
        }
        return result;
    }

    @Override
    public FieldDef rewriteFieldDef(FieldDef value) {
        currentMember = value.getName();
        inStaticValue = true;
        try {
            return rewriteField(value);
        } finally {
            currentMember = "";
            inStaticValue = false;
        }
    }

    private FieldDef rewriteField(FieldDef value) {
        FieldDef result = super.rewriteFieldDef(value);
        // C1: the DEFINITION must be renamed too
        String originalClass = currentClass.get();
        RenamePlan.Target renamed = plan.field(originalClass, value.getName(), value.getType().getDescriptor());
        if (renamed != null) {
            result = FieldDef.of(renamed.newName(), result.getType(),
                    result.getAccessFlags(), result.getHiddenApiFlags(),
                    result.getInitialValue(), result.getAnnotations());
            bump(renamed.op());
        }
        for (Map<String, Object> op : opsOf("flip-flags")) {
            if (op.containsKey("field") && classHit(op, ownerName())
                    && matches(op, "field", value.getName())
                    && descriptorHit(op, value.getType().getDescriptor())) {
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

    /**
     * One dex of the input: deletions, the rewrite, and the classes the add ops put in it.
     *
     * @param first        this is the first dex of the whole input
     * @param firstOfEntry this is the first dex of its own file or zip entry — a
     *                     container entry has several, and all of them answer to
     *                     the entry's name, so without this an add op naming
     *                     {@code "dex": "classes.dex"} put its class in every
     *                     part and validate then found a duplicate_class
     */
    Dex rewriteUnit(DexUnit unit, Dex source, boolean first, boolean firstOfEntry) {
        changed = false;
        List<ClassDef> out = new ArrayList<>();
        for (ClassDef cls : source.getClasses()) {
            currentClass.set(cls.getType().getName());
            boolean delete = false;
            for (Map<String, Object> op : opsOf("delete-class")) {
                if (classHit(op, cls.getType().getName())) {
                    bump(op);
                    delete = true;
                    deleted.add(cls.getType());
                }
            }
            if (!delete) {
                out.add(rewriteClassDef(cls));
            }
        }
        for (var e : added.entrySet()) {
            Object dex = e.getKey().get("dex");
            if (dex == null ? first
                    : dex.equals(unit.dex())
                      || (dex.equals(unit.entry()) && firstOfEntry)) {
                currentClass.set(e.getValue().getType().getName());
                bump(e.getKey());
                out.add(e.getValue());
            }
        }
        return Dex.raw(out);
    }

    @Override
    public ClassDef rewriteClassDef(ClassDef value) {
        currentClass.set(value.getType().getName());
        ClassDef result = super.rewriteClassDef(value);
        for (Map<String, Object> op : opsOf("add-method")) {
            if (classHit(op, value.getType().getName())) {
                MethodDef method = newMethods.get(op);
                for (MethodDef m : result.getMethods()) {
                    if (CodeWalk.signature(m).equals(CodeWalk.signature(method))) {
                        throw new UsageException("add-method: class '" + ownerName() + "' already has '"
                                + CodeWalk.signature(m) + "' — use replace-method-body");
                    }
                }
                List<MethodDef> methods = new ArrayList<>();
                result.getMethods().forEach(methods::add);
                methods.add(method);
                result = ClassDef.of(result.getType(), result.getAccessFlags(), result.getSuperclass(),
                        result.getInterfaces(), result.getSourceFile(), result.getFields(),
                        methods, result.getAnnotations());
                bump(op);
            }
        }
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
     * Drop the blank and {@code #} comment lines above the first directive.
     *
     * <p>A full {@code .method … .end method} block is told from a bare body by
     * its first line, so a comment above the header made the whole block look
     * like a fragment: it was wrapped in the synthetic frame with the real
     * {@code .method} still inside, and failed "unexpected token: .method".
     * Comments above the header carry nothing the replacement needs — the header
     * line itself is dropped either way.
     */
    static String dropLeadingComments(String smali) {
        String rest = smali;
        while (true) {
            String trimmed = rest.stripLeading();
            if (!trimmed.startsWith("#")) {
                return trimmed;
            }
            int newline = trimmed.indexOf('\n');
            if (newline < 0) {
                return ""; // comments only: no body at all
            }
            rest = trimmed.substring(newline + 1);
        }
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

    private static boolean isStatic(MethodDef m) {
        return (m.getAccessFlags() & AccessFlag.STATIC.value()) != 0;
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

    static int flagValue(String name) {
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
