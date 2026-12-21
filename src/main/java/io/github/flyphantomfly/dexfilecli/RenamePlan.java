package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.FieldDef;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.TypeId;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What the member renames of one pass really rename. A virtual method takes
 * along every method that overrides it or that it overrides, in all classes of
 * the input: renaming one of them alone silently ends the override. References
 * through a subclass that inherits the member follow too.
 */
final class RenamePlan {

    record Target(Map<String, Object> op, String newName) {
    }

    /** java.lang.Object's overridable methods: renaming an override of one breaks its callers in the framework. */
    private static final Set<String> OBJECT_VIRTUALS = Set.of("clone()Ljava/lang/Object;",
            "equals(Ljava/lang/Object;)Z", "finalize()V", "hashCode()I", "toString()Ljava/lang/String;");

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
            Set<String> declaring = new LinkedHashSet<>(List.of(owner));
            if (m.isVirtual()) {
                if (OBJECT_VIRTUALS.contains(sig)) {
                    throw new UsageException(owner + "->" + sig + " overrides java.lang.Object; renaming it "
                            + "would stop the framework from calling it");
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

    void check() {
        slotChecks.forEach(Runnable::run);
    }

    void addField(Map<String, Object> op, String owner, String name, String type, String newName) {
        for (FieldDef f : classes.get(owner).getFields()) {
            String desc = f.getType().getDescriptor();
            if (!f.getName().equals(name) || type != null && !type.equals(desc)) {
                continue;
            }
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
            Set<String> related = closure(cls, true);
            related.addAll(closure(cls, false));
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
