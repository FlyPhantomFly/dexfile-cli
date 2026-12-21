package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.builder.ClassBuilder;
import com.v7878.dex.builder.CodeBuilder;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.TypeId;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.Map;
import java.util.Set;

/** The return-constant op: a body that returns one value. */
final class ConstantBody {

    private static final int NATIVE = 0x100;
    private static final int ABSTRACT = 0x400;
    private static final int STATIC = 0x8;
    private static final Set<String> TAKES_STRING = Set.of("Ljava/lang/String;", "Ljava/lang/CharSequence;",
            "Ljava/lang/Object;");

    private ConstantBody() {
    }

    /** *method* with the new body; a native method becomes a normal one. */
    static MethodDef apply(MethodDef method, Map<String, Object> op) {
        String where = "return-constant on " + CodeWalk.signature(method);
        if (method.getName().startsWith("<")) {
            throw new UsageException(where + ": a constructor cannot be replaced by a constant");
        }
        if ((method.getAccessFlags() & ABSTRACT) != 0) {
            throw new UsageException(where + ": the method is abstract; patch the class that implements it");
        }
        TypeId type = method.getReturnType();
        Object value = op.get("value");
        char kind = type.getShorty();
        if (kind != 'V' && !op.containsKey("value")) {
            throw new UsageException(where + " needs 'value'");
        }
        ClassDef holder = ClassBuilder.build(TypeId.of("Lx;"), cb -> cb.withSuperclass(TypeId.OBJECT)
                .withMethodBody(method.getName(), method.getProto(), 1 | method.getAccessFlags() & STATIC, 2,
                        code -> body(code, kind, type, value, where)));
        return MethodDef.unchecked(method.getName(), type, method.getParameters(),
                method.getAccessFlags() & ~NATIVE, method.getHiddenApiFlags(),
                holder.getMethods().iterator().next().getImplementation(), method.getAnnotations());
    }

    private static void body(CodeBuilder code, char kind, TypeId type, Object value, String where) {
        switch (kind) {
            case 'V' -> {
                if (value != null) {
                    throw new UsageException(where + ": a void method returns no value");
                }
                code.return_void();
            }
            case 'Z' -> {
                if (!(value instanceof Boolean b)) {
                    throw new UsageException(where + ": 'value' must be true or false");
                }
                code.const_(0, b ? 1 : 0).return_(0);
            }
            case 'B' -> code.const_(0, (int) integer(value, Byte.MIN_VALUE, Byte.MAX_VALUE, where)).return_(0);
            case 'S' -> code.const_(0, (int) integer(value, Short.MIN_VALUE, Short.MAX_VALUE, where)).return_(0);
            case 'C' -> code.const_(0, (int) integer(value, 0, Character.MAX_VALUE, where)).return_(0);
            case 'I' -> code.const_(0, (int) integer(value, Integer.MIN_VALUE, Integer.MAX_VALUE, where)).return_(0);
            case 'J' -> code.const_wide(0, integer(value, Long.MIN_VALUE, Long.MAX_VALUE, where)).return_wide(0);
            case 'F' -> code.const_(0, Float.floatToRawIntBits((float) number(value, where))).return_(0);
            case 'D' -> code.const_wide(0, Double.doubleToRawLongBits(number(value, where))).return_wide(0);
            default -> {
                if (value instanceof String s && TAKES_STRING.contains(type.getDescriptor())) {
                    code.const_string(0, s).return_object(0);
                } else if (value == null) {
                    code.const_(0, 0).return_object(0);
                } else {
                    throw new UsageException(where + ": a method that returns " + type.getDescriptor()
                            + " can only be made to return null" + (TAKES_STRING.contains(type.getDescriptor())
                            ? " or a string" : ""));
                }
            }
        }
    }

    private static long integer(Object value, long min, long max, String where) {
        if (!(value instanceof Long || value instanceof Integer)
                || ((Number) value).longValue() < min || ((Number) value).longValue() > max) {
            throw new UsageException(where + ": 'value' must be an integer from " + min + " to " + max);
        }
        return ((Number) value).longValue();
    }

    private static double number(Object value, String where) {
        if (!(value instanceof Number n)) {
            throw new UsageException(where + ": 'value' must be a number");
        }
        return n.doubleValue();
    }
}
