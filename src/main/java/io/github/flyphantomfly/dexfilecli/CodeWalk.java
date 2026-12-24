package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.immutable.CallSiteId;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.ExceptionHandler;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodHandleId;
import com.v7878.dex.immutable.TryBlock;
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
        /**
         * *offset* is in 16-bit code units, as smali offsets are.
         *
         * <p>*ins* is null when the reference is a catch handler's exception
         * type: that type is named in the method's try/catch table rather than
         * by any instruction, and *offset* is then the address the handler
         * guards.
         */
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
            // A caught exception type is named in the try/catch table, not in an
            // instruction, so walking instructions alone missed every `.catch`:
            // xrefs --class java.lang.NoSuchFieldError listed 10 rows where
            // baksmali prints 248 .catch lines, and a class used only in a catch
            // gave 0. The handler is reported at the address it guards.
            for (TryBlock block : m.getImplementation().getTryBlocks()) {
                for (ExceptionHandler handler : block.getHandlers()) {
                    if (handler.getExceptionType() != null) {
                        visitor.reference(cls, m, handler.getAddress(), null,
                                handler.getExceptionType());
                    }
                }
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
