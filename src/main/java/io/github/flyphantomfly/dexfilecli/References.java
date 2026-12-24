package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.FieldDef;
import com.v7878.dex.immutable.FieldId;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.TypeId;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Member references whose declaring class is in the file but which no class of
 * the file declares. DexFile's ClassPath calls all of these non-determinable,
 * because java.lang.Object is never in the file; here a hierarchy that ends at
 * java.lang.Object is complete, so the member is known to be missing.
 */
final class References {

    /** How many references a report lists. */
    static final int SAMPLE = 20;

    enum Lookup {
        FOUND,
        /** Declared nowhere, and the whole hierarchy is known. */
        MISSING,
        /** Not in the file, but the hierarchy leaves it, so it may be inherited. */
        NOT_IN_FILE
    }

    /**
     * What a reference through any class can reach in java.lang.Object, by name
     * and descriptor. ART looks a constructor up through the superclasses like
     * any method, so Object's {@code <init>()V} is one of them.
     */
    static final Set<String> OBJECT_METHODS = Set.of("<init>()V", "clone()Ljava/lang/Object;",
            "equals(Ljava/lang/Object;)Z", "finalize()V", "getClass()Ljava/lang/Class;", "hashCode()I",
            "notify()V", "notifyAll()V", "toString()Ljava/lang/String;", "wait()V", "wait(J)V", "wait(JI)V");

    private final Map<TypeId, ClassDef> classes;

    References(Map<TypeId, ClassDef> classes) {
        this.classes = classes;
    }

    private static boolean isFramework(String name) {
        return name.startsWith("java.") || name.startsWith("javax.") || name.startsWith("dalvik.")
                || name.startsWith("android.") && !name.startsWith("android.support.")
                && !name.startsWith("android.arch.");
    }

    static String key(MethodId id) {
        return id.getDeclaringClass().getDescriptor() + "->" + id.getName() + id.getProto().getDescriptor();
    }

    static String key(FieldId id) {
        return id.getDeclaringClass().getDescriptor() + "->" + id.getName() + ":" + id.getType().getDescriptor();
    }

    Lookup lookup(MethodId id) {
        return walk(id.getDeclaringClass(), cls -> {
            for (MethodDef m : cls.getMethods()) {
                if (m.getName().equals(id.getName()) && m.getProto().equals(id.getProto())) {
                    return true;
                }
            }
            return false;
        }, OBJECT_METHODS.contains(id.getName() + id.getProto().getDescriptor()));
    }

    Lookup lookup(FieldId id) {
        return walk(id.getDeclaringClass(), cls -> {
            for (FieldDef f : cls.getFields()) {
                if (f.getName().equals(id.getName()) && f.getType().equals(id.getType())) {
                    return true;
                }
            }
            return false;
        }, false);
    }

    private Lookup walk(TypeId start, java.util.function.Predicate<ClassDef> declares, boolean objectHasIt) {
        Deque<TypeId> todo = new ArrayDeque<>(List.of(start));
        Set<TypeId> seen = new HashSet<>();
        boolean leaves = false;
        while (!todo.isEmpty()) {
            TypeId type = todo.pop();
            if (!seen.add(type)) {
                continue;
            }
            ClassDef cls = classes.get(type);
            if (cls == null) {
                if (!type.equals(TypeId.OBJECT)) {
                    leaves = true;
                } else if (objectHasIt) {
                    return Lookup.FOUND;
                }
                continue;
            }
            if (declares.test(cls)) {
                return Lookup.FOUND;
            }
            // an app may ship a stub of a framework class; the device's own copy,
            // with more members, is the one that loads
            leaves |= isFramework(type.getName());
            if (cls.getSuperclass() != null) {
                todo.push(cls.getSuperclass());
            }
            cls.getInterfaces().forEach(todo::push);
        }
        return leaves ? Lookup.NOT_IN_FILE : Lookup.MISSING;
    }

    /** Every member reference that the classes of these dexes should hold and do not. */
    static Set<String> notFound(List<DexIO.DexReaderCache> dexes) {
        Map<TypeId, ClassDef> byType = new HashMap<>();
        for (DexIO.DexReaderCache dex : dexes) {
            for (ClassDef cls : dex.getClasses()) {
                byType.putIfAbsent(cls.getType(), cls);
            }
        }
        References refs = new References(byType);
        Set<String> out = new TreeSet<>();
        for (DexIO.DexReaderCache ids : dexes) {
            for (MethodId id : ids.getMethods()) {
                if (byType.containsKey(id.getDeclaringClass()) && refs.lookup(id) != Lookup.FOUND) {
                    out.add(key(id));
                }
            }
            for (FieldId id : ids.getFields()) {
                if (byType.containsKey(id.getDeclaringClass()) && refs.lookup(id) != Lookup.FOUND) {
                    out.add(key(id));
                }
            }
        }
        return out;
    }
}
