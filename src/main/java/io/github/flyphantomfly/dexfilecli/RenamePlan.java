package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.FieldDef;
import com.v7878.dex.immutable.FieldId;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.TypeId;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What the member renames of one pass really rename. A virtual method takes
 * along every method that overrides it or that it overrides, in all classes of
 * the input: renaming one of them alone silently ends the override. References
 * through a subclass that inherits the member follow too. Every reference in
 * the input must reach the same member afterwards.
 */
final class RenamePlan {

    record Target(Map<String, Object> op, String newName) {
    }

    /** java.lang.Object's overridable methods: renaming an override of one breaks its callers in the framework. */
    private static final Set<String> OBJECT_VIRTUALS = Set.of("clone()Ljava/lang/Object;",
            "equals(Ljava/lang/Object;)Z", "finalize()V", "hashCode()I", "toString()Ljava/lang/String;");

    private static final String OBJECT = "java.lang.Object";

    /** A member by its class and the name the input gives it. */
    private record Member(String owner, String name) {
    }

    /** A lookup that passed a class outside the input, which may declare the member. */
    private static final Member UNKNOWN = new Member("", "");

    private final Map<String, ClassDef> classes = new HashMap<>();
    /** class → the classes that extend or implement it. */
    private final Map<String, List<String>> children = new HashMap<>();
    /** "owner->name(params)ret" or "owner->name:type", as the input has them, for definitions and references. */
    private final Map<String, Target> targets = new HashMap<>();
    /** Per op, the definitions outside the op's own class that it renames too. */
    final Map<Map<String, Object>, List<String>> alsoRenamed = new IdentityHashMap<>();
    /** Per op, the classes outside the input its methods may override something in. */
    final Map<Map<String, Object>, Set<String>> outside = new IdentityHashMap<>();

    /** Run once every op is known: names swapped in one pass are free again. */
    private final List<Runnable> slotChecks = new ArrayList<>();
    /** The old and new names of the renamed methods, and of the renamed fields: only a reference by one of them can change. */
    private final Set<String> methodNames = new HashSet<>();
    private final Set<String> fieldNames = new HashSet<>();

    RenamePlan(List<ClassDef> defs) {
        for (ClassDef cls : defs) {
            String name = cls.getType().getName();
            if (classes.putIfAbsent(name, cls) == null) {
                for (String parent : parents(cls)) {
                    children.computeIfAbsent(parent, k -> new ArrayList<>()).add(name);
                }
            }
        }
    }

    boolean defines(String owner) {
        return classes.containsKey(owner);
    }

    Target method(String owner, String name, String descriptor) {
        return targets.get(owner + "->" + name + descriptor);
    }

    Target field(String owner, String name, String type) {
        return targets.get(owner + "->" + name + ":" + type);
    }

    void addMethod(Map<String, Object> op, String owner, String name, String descriptor, String newName) {
        for (MethodDef m : classes.get(owner).getMethods()) {
            String desc = m.getProto().getDescriptor();
            if (!m.getName().equals(name) || descriptor != null && !descriptor.equals(desc)) {
                continue;
            }
            String sig = name + desc;
            if (name.startsWith("<")) {
                throw new UsageException("a constructor or class initializer cannot be renamed: " + owner + "->" + sig);
            }
            methodNames.add(name);
            methodNames.add(newName);
            Set<String> declaring = new LinkedHashSet<>(List.of(owner));
            if (m.isVirtual()) {
                if (OBJECT_VIRTUALS.contains(sig)) {
                    throw new UsageException(owner + "->" + sig + " overrides java.lang.Object; renaming it "
                            + "would stop the framework from calling it");
                }
                // the framework would call it in place of Object's method, or, onto a final one, ART refuses the class
                if (References.OBJECT_METHODS.contains(newName + desc)) {
                    throw new UsageException("renaming " + owner + "->" + sig + " to " + newName
                            + " would make it override java.lang.Object->" + newName + desc);
                }
                overrideFamily(declaring, sig);
                slotChecks.add(() -> refuseNewOverride(declaring, newName + desc, sig));
                for (String cls : declaring) {
                    for (String up : closure(cls, true)) {
                        if (!classes.containsKey(up) && !up.equals("java.lang.Object")) {
                            outside.computeIfAbsent(op, k -> new LinkedHashSet<>()).add(up);
                        }
                    }
                }
            }
            for (String cls : declaring) {
                put(cls + "->" + sig, op, newName);
                if (!cls.equals(owner)) {
                    alsoRenamed.computeIfAbsent(op, k -> new ArrayList<>()).add(cls + "->" + sig);
                }
                inheritors(cls, c -> declared(c, sig) != null).forEach(c -> put(c + "->" + sig, op, newName));
            }
        }
    }

    /** Run once every op is known, with the dexes of the input. */
    void check(List<DexIO.DexReaderCache> inputs) {
        slotChecks.forEach(Runnable::run);
        if (methodNames.isEmpty() && fieldNames.isEmpty()) {
            return;
        }
        for (DexIO.DexReaderCache dex : inputs) {
            for (MethodId id : dex.getMethods()) {
                if (methodNames.contains(id.getName())) {
                    keepsItsTarget(References.key(id), id.getDeclaringClass().getName(), id.getName(), "",
                            id.getProto().getDescriptor());
                }
            }
            for (FieldId id : dex.getFields()) {
                if (fieldNames.contains(id.getName())) {
                    keepsItsTarget(References.key(id), id.getDeclaringClass().getName(), id.getName(), ":",
                            id.getType().getDescriptor());
                }
            }
        }
    }

    /**
     * The reference must reach the member it reached before the renames. A new
     * name an ancestor already has takes over the references to the ancestor's
     * member; a subclass that has the new name takes the references the plan
     * re-points through it.
     */
    private void keepsItsTarget(String ref, String cls, String name, String sep, String desc) {
        if (!classes.containsKey(cls)) {
            return;
        }
        boolean field = !sep.isEmpty();
        Member before = field ? findField(cls, name, desc, false, new HashSet<>()) : findMethod(cls, name, desc, false);
        if (before == null || before == UNKNOWN) {
            return; // broken already, or decided outside the input
        }
        Target t = targets.get(cls + "->" + name + sep + desc);
        String now = t == null ? name : t.newName();
        Member after = field ? findField(cls, now, desc, true, new HashSet<>()) : findMethod(cls, now, desc, true);
        if (!before.equals(after)) {
            throw new UsageException("the renames would make " + ref + " reach " + show(after, sep, desc)
                    + " instead of " + show(before, sep, desc));
        }
    }

    private String show(Member m, String sep, String desc) {
        if (m == null) {
            return "nothing";
        }
        if (m == UNKNOWN) {
            return "a member outside the input";
        }
        Target t = targets.get(m.owner() + "->" + m.name() + sep + desc);
        return m.owner() + "->" + m.name() + sep + desc + (t == null ? "" : " (renamed " + t.newName() + ")");
    }

    /** A declared member's name, as the input has it or after the renames. */
    private String nameOf(String cls, String name, String sepDesc, boolean after) {
        Target t = after ? targets.get(cls + "->" + name + sepDesc) : null;
        return t == null ? name : t.newName();
    }

    /** Field resolution: the class, its interfaces, then its superclass. */
    private Member findField(String cls, String name, String type, boolean after, Set<String> seen) {
        if (!seen.add(cls)) {
            return null;
        }
        ClassDef def = classes.get(cls);
        if (def == null) {
            return cls.equals(OBJECT) ? null : UNKNOWN;
        }
        for (FieldDef f : def.getFields()) {
            if (f.getType().getDescriptor().equals(type) && nameOf(cls, f.getName(), ":" + type, after).equals(name)) {
                return new Member(cls, f.getName());
            }
        }
        for (TypeId i : def.getInterfaces()) {
            Member m = findField(i.getName(), name, type, after, seen);
            // a framework interface is taken to have no such field: its fields are constants with names of their own
            if (m != null && m != UNKNOWN) {
                return m;
            }
        }
        return def.getSuperclass() == null ? null : findField(def.getSuperclass().getName(), name, type, after, seen);
    }

    /**
     * Method resolution as ART does it. For a class: the class and its
     * superclasses, then what their interfaces give them. For an interface:
     * the interface, its superinterfaces, then java.lang.Object.
     */
    private Member findMethod(String cls, String name, String desc, boolean after) {
        boolean objectHasIt = References.OBJECT_METHODS.contains(name + desc);
        if (classes.get(cls).isInterface()) {
            Member m = declaredMethod(cls, name, desc, after);
            if (m == null) {
                m = interfaceMethod(List.of(cls), name, desc, after);
            }
            return m != null ? m : objectHasIt ? new Member(OBJECT, name) : null;
        }
        List<String> chain = new ArrayList<>();
        for (String c = cls; c != null && !chain.contains(c); ) {
            ClassDef def = classes.get(c);
            if (def == null) {
                if (!c.equals(OBJECT)) {
                    return UNKNOWN;
                }
                if (objectHasIt) {
                    return new Member(OBJECT, name);
                }
                break;
            }
            Member m = declaredMethod(c, name, desc, after);
            if (m != null) {
                return m;
            }
            chain.add(c);
            c = def.getSuperclass() == null ? null : def.getSuperclass().getName();
        }
        return interfaceMethod(chain, name, desc, after);
    }

    private Member declaredMethod(String cls, String name, String desc, boolean after) {
        for (MethodDef m : classes.get(cls).getMethods()) {
            if (m.getProto().getDescriptor().equals(desc) && nameOf(cls, m.getName(), desc, after).equals(name)) {
                return new Member(cls, m.getName());
            }
        }
        return null;
    }

    /** A default or abstract method the interfaces of these classes declare, or UNKNOWN when one of them is outside the input. */
    private Member interfaceMethod(List<String> owners, String name, String desc, boolean after) {
        Deque<String> todo = new ArrayDeque<>();
        owners.forEach(c -> classes.get(c).getInterfaces().forEach(i -> todo.add(i.getName())));
        Set<String> seen = new HashSet<>();
        boolean outside = false;
        while (!todo.isEmpty()) {
            String i = todo.poll();
            if (!seen.add(i)) {
                continue;
            }
            ClassDef def = classes.get(i);
            if (def == null) {
                outside = true;
                continue;
            }
            for (MethodDef m : def.getMethods()) {
                if (m.isVirtual() && m.getProto().getDescriptor().equals(desc)
                        && nameOf(i, m.getName(), desc, after).equals(name)) {
                    return new Member(i, m.getName());
                }
            }
            def.getInterfaces().forEach(s -> todo.add(s.getName()));
        }
        return outside ? UNKNOWN : null;
    }

    void addField(Map<String, Object> op, String owner, String name, String type, String newName) {
        for (FieldDef f : classes.get(owner).getFields()) {
            String desc = f.getType().getDescriptor();
            if (!f.getName().equals(name) || type != null && !type.equals(desc)) {
                continue;
            }
            fieldNames.add(name);
            fieldNames.add(newName);
            put(owner + "->" + name + ":" + desc, op, newName);
            inheritors(owner, c -> classes.get(c).findField(name, f.getType()) != null)
                    .forEach(c -> put(c + "->" + name + ":" + desc, op, newName));
        }
    }

    private void put(String key, Map<String, Object> op, String newName) {
        Target old = targets.putIfAbsent(key, new Target(op, newName));
        if (old != null && !old.newName().equals(newName)) {
            throw new UsageException("two rename ops give '" + key + "' different names: '"
                    + old.newName() + "' and '" + newName + "'");
        }
    }

    /** Grows *declaring* to every class whose method of this signature shares a virtual slot with it. */
    private void overrideFamily(Set<String> declaring, String sig) {
        Deque<String> todo = new ArrayDeque<>(declaring);
        while (!todo.isEmpty()) {
            String cls = todo.pop();
            Set<String> related = new LinkedHashSet<>();
            for (String down : closure(cls, false)) {
                // a class can join two interfaces that both declare the method
                related.addAll(closure(down, true));
            }
            for (String c : related) {
                MethodDef m = declared(c, sig);
                if (m != null && m.isVirtual() && connected(c, cls) && declaring.add(c)) {
                    todo.push(c);
                }
            }
        }
    }

    /** One is above the other, or a class inherits both. */
    private boolean connected(String a, String b) {
        Set<String> below = closure(a, false);
        below.retainAll(closure(b, false));
        return !below.isEmpty();
    }

    /** The new name must not make the method override, or be overridden by, an unrelated one. */
    private void refuseNewOverride(Set<String> declaring, String newSig, String oldSig) {
        for (String cls : declaring) {
            // as in overrideFamily: B extends A implements J joins A's method to J's
            Set<String> related = new LinkedHashSet<>();
            for (String down : closure(cls, false)) {
                related.addAll(closure(down, true));
            }
            for (String c : related) {
                MethodDef m = declared(c, newSig);
                if (m != null && m.isVirtual() && !targets.containsKey(c + "->" + newSig)) {
                    throw new UsageException("renaming " + cls + "->" + oldSig + " would make it share a slot with "
                            + c + "->" + newSig);
                }
            }
        }
    }

    /** The class itself and everything above it, or everything below it. */
    private Set<String> closure(String start, boolean up) {
        Set<String> out = new LinkedHashSet<>();
        Deque<String> todo = new ArrayDeque<>(List.of(start));
        while (!todo.isEmpty()) {
            String cls = todo.pop();
            if (out.add(cls)) {
                if (up && classes.containsKey(cls)) {
                    parents(classes.get(cls)).forEach(todo::push);
                } else if (!up) {
                    children.getOrDefault(cls, List.of()).forEach(todo::push);
                }
            }
        }
        return out;
    }

    /** Classes below *owner* that inherit its member, stopping where one declares its own. */
    private Set<String> inheritors(String owner, java.util.function.Predicate<String> declares) {
        Set<String> out = new LinkedHashSet<>();
        Deque<String> todo = new ArrayDeque<>(children.getOrDefault(owner, List.of()));
        while (!todo.isEmpty()) {
            String cls = todo.pop();
            if (!declares.test(cls) && out.add(cls)) {
                children.getOrDefault(cls, List.of()).forEach(todo::push);
            }
        }
        return out;
    }

    private MethodDef declared(String owner, String sig) {
        ClassDef cls = classes.get(owner);
        if (cls != null) {
            for (MethodDef m : cls.getMethods()) {
                if (sig.startsWith(m.getName()) && sig.equals(CodeWalk.signature(m))) {
                    return m;
                }
            }
        }
        return null;
    }

    private static List<String> parents(ClassDef cls) {
        List<String> out = new ArrayList<>();
        if (cls.getSuperclass() != null) {
            out.add(cls.getSuperclass().getName());
        }
        for (TypeId i : cls.getInterfaces()) {
            out.add(i.getName());
        }
        return out;
    }
}
