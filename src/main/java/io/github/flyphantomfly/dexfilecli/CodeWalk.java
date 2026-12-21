package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.immutable.CallSiteId;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodHandleId;
import com.v7878.dex.immutable.bytecode.Instruction;
import com.v7878.dex.immutable.bytecode.iface.DualReferenceInstruction;
import com.v7878.dex.immutable.bytecode.iface.SingleReferenceInstruction;
import com.v7878.dex.immutable.value.EncodedMethodHandle;
import com.v7878.dex.immutable.value.EncodedString;
import com.v7878.dex.immutable.value.EncodedValue;

import java.util.function.Consumer;
import static io.github.flyphantomfly.dexfilecli.DexInput.*;

/** Walks the references in the code of a dex, shared by xrefs, strings and methods. */
final class CodeWalk {

    private CodeWalk() {
    }

    interface Visitor {
        /** *offset* is in 16-bit code units, as smali offsets are. */
        void reference(ClassDef cls, MethodDef method, int offset, Instruction ins, Object reference);
    }

    /** Hands over every class that reads; returns how many do not. */
    static int classes(DexIO.DexReaderCache cache, Consumer<ClassDef> visitor) {
        int unreadable = 0;
        for (int i = 0; i < cache.getClassCount(); i++) {
            ClassDef cls;
            try {
                cls = cache.getClass(i);
            } catch (RuntimeException e) {
                unreadable++;
                continue;
            }
            visitor.accept(cls);
        }
        return unreadable;
    }

    static void code(ClassDef cls, Visitor visitor) {
        for (MethodDef m : cls.getMethods()) {
            if (m.getImplementation() == null) {
                continue;
            }
            int offset = 0;
            for (Instruction ins : m.getImplementation().getInstructions()) {
                if (ins instanceof SingleReferenceInstruction s) {
                    int at = offset;
                    expand(s.getReference1(), r -> visitor.reference(cls, m, at, ins, r));
                    if (ins instanceof DualReferenceInstruction d) {
                        expand(d.getReference2(), r -> visitor.reference(cls, m, at, ins, r));
                    }
                }
                offset += ins.getUnitCount();
            }
        }
    }

    /** invoke-custom and const-method-handle reach their target through a handle. */
    private static void expand(Object ref, Consumer<Object> out) {
        if (ref instanceof CallSiteId site) {
            expand(site.getMethodHandle(), out);
            for (EncodedValue v : site.getExtraArguments()) {
                if (v instanceof EncodedMethodHandle h) {
                    expand(h.getValue(), out);
                } else if (v instanceof EncodedString s) {
                    out.accept(s.getValue());
                }
            }
        } else if (ref instanceof MethodHandleId handle) {
            out.accept(handle.getMember());
        } else {
            out.accept(ref);
        }
    }

    static String signature(MethodDef m) {
        return m.getName() + m.getProto().getDescriptor();
    }
}
