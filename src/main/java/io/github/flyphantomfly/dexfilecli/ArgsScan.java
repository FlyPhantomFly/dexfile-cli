package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.Opcode;
import com.v7878.dex.analysis.AnalyzedMethod;
import com.v7878.dex.analysis.Position;
import com.v7878.dex.analysis.Register;
import com.v7878.dex.immutable.FieldDef;
import com.v7878.dex.immutable.FieldId;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.immutable.bytecode.ArrayPayload;
import com.v7878.dex.immutable.bytecode.Instruction;
import com.v7878.dex.immutable.bytecode.InstructionNrc;
import com.v7878.dex.immutable.bytecode.InstructionNv5c;
import com.v7878.dex.immutable.bytecode.iface.LiteralInstruction;
import com.v7878.dex.immutable.bytecode.iface.WideLiteralInstruction;
import com.v7878.dex.immutable.value.EncodedBoolean;
import com.v7878.dex.immutable.value.EncodedByte;
import com.v7878.dex.immutable.value.EncodedChar;
import com.v7878.dex.immutable.value.EncodedDouble;
import com.v7878.dex.immutable.value.EncodedFloat;
import com.v7878.dex.immutable.value.EncodedInt;
import com.v7878.dex.immutable.value.EncodedLong;
import com.v7878.dex.immutable.value.EncodedNull;
import com.v7878.dex.immutable.value.EncodedShort;
import com.v7878.dex.immutable.value.EncodedString;
import com.v7878.dex.immutable.value.EncodedType;
import com.v7878.dex.immutable.value.EncodedValue;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;

/**
 * DXF-1, xrefs --args: at each call to the method, the constants that can reach each argument register,
 * found by {@link ReachingConstants} inside the calling method.
 */
final class ArgsScan {

    private static final int STATIC = 0x8;
    private static final int FINAL = 0x10;
    private static final Set<Opcode> STATIC_CALLS = Set.of(Opcode.INVOKE_STATIC, Opcode.INVOKE_STATIC_RANGE);

    private ArgsScan() {
    }

    static Map<String, Object> args(String input, XrefsCommand.Query q, int limit, Integer apiOverride, String era) {
        List<Object> skipped = new ArrayList<>();
        List<DexUnit> units = load(input, apiOverride, era, false, skipped);
        Map<FieldId, FieldDef> constants = constants(units);
        List<Object> rows = new ArrayList<>();
        int[] n = new int[3]; // calls, unreadable classes, calls with an unresolved argument
        for (DexUnit unit : units) {
            Set<Object> wanted = XrefsCommand.wanted(unit.rr().cache(), q);
            if (wanted.isEmpty()) {
                continue;
            }
            boolean legacy = unit.rr().version().isMilestone();
            n[1] += CodeWalk.classes(unit.rr().cache(), cls -> {
                ReachingConstants.Methods methods = new ReachingConstants.Methods(cls, legacy, wanted::contains);
                CodeWalk.code(cls, (c, m, offset, ins, ref) -> {
                    if (!(ref instanceof MethodId id) || !wanted.contains(id) || ins == null) {
                        return;
                    }
                    AnalyzedMethod analyzed = methods.analyze(m);
                    List<Object> args = analyzed == null
                            ? allUnresolved(id, ins, "method does not analyze", methods.failure())
                            : arguments(analyzed, methods.position(offset), id, constants);
                    if (anyUnresolved(args)) {
                        n[2]++;
                    }
                    if (n[0]++ < limit) {
                        rows.add(unit.label(Json.obj("class", c.getType().getName(), "method", CodeWalk.signature(m),
                                "offset", offset, "op", ins.getName(), "target", References.key(id), "args", args)));
                    }
                });
            });
        }
        Map<String, Object> out = Json.obj("input", input, "total", n[0], "shown", rows.size(),
                "truncated", n[0] > rows.size(), "unresolved_total", n[2], "calls", rows,
                "dexes_scanned", units.size());
        XrefsCommand.report(out, n[1], skipped);
        out.put("scope", "constants that reach an argument inside the calling method: no other method, no field "
                + "written at run time, no string building");
        return out;
    }

    @SuppressWarnings("unchecked")
    private static boolean anyUnresolved(List<Object> args) {
        // the receiver is an object made at run time almost always: it would make every call unresolved
        for (Object arg : args) {
            if (Boolean.TRUE.equals(((Map<String, Object>) arg).get("receiver"))) {
                continue;
            }
            for (Object v : (List<Object>) ((Map<String, Object>) arg).get("values")) {
                if ("unresolved".equals(((Map<String, Object>) v).get("kind"))) {
                    return true;
                }
            }
        }
        return false;
    }

    /** static final fields with an initial value in the input, the first definition winning. */
    private static Map<FieldId, FieldDef> constants(List<DexUnit> units) {
        Map<FieldId, FieldDef> out = new HashMap<>();
        for (DexUnit unit : units) {
            CodeWalk.classes(unit.rr().cache(), cls -> {
                for (FieldDef f : cls.getStaticFields()) {
                    if ((f.getAccessFlags() & (STATIC | FINAL)) == (STATIC | FINAL) && f.getInitialValue() != null) {
                        out.putIfAbsent(FieldId.of(cls.getType(), f.getName(), f.getType()), f);
                    }
                }
            });
        }
        return out;
    }

    /** The parameter types the call's registers hold, the receiver first for a call on an object. */
    private static List<TypeId> slots(MethodId id, Instruction ins) {
        List<TypeId> types = new ArrayList<>();
        if (!STATIC_CALLS.contains(ins.getOpcode())) {
            types.add(id.getDeclaringClass());
        }
        types.addAll(id.getProto().getParameterTypes());
        return types;
    }

    private static List<Object> allUnresolved(MethodId id, Instruction ins, String reason, String detail) {
        List<Object> out = new ArrayList<>();
        List<TypeId> types = slots(id, ins);
        for (int i = 0; i < types.size(); i++) {
            out.add(arg(id, ins, i, types.get(i), List.of(unresolved(reason, detail))));
        }
        return out;
    }

    private static Map<String, Object> arg(MethodId id, Instruction ins, int i, TypeId type, List<Object> values) {
        Map<String, Object> row = Json.obj("index", i, "type", type.getDescriptor());
        if (i == 0 && !STATIC_CALLS.contains(ins.getOpcode())) {
            row.put("receiver", true);
        }
        row.put("values", values);
        return row;
    }

    private static List<Object> arguments(AnalyzedMethod method, Position call, MethodId id,
                                          Map<FieldId, FieldDef> constants) {
        Instruction ins = call.instruction();
        List<Integer> registers = new ArrayList<>();
        if (ins instanceof InstructionNv5c v) {
            int[] all = {v.getRegister1(), v.getRegister2(), v.getRegister3(), v.getRegister4(), v.getRegister5()};
            for (int i = 0; i < v.getRegisterCount(); i++) {
                registers.add(all[i]);
            }
        } else if (ins instanceof InstructionNrc r) {
            for (int i = 0; i < r.getRegisterCount(); i++) {
                registers.add(r.getStartRegister() + i);
            }
        } else {
            return allUnresolved(id, ins, "method handle", "called through " + ins.getName());
        }
        if (!call.isRuntimeReachable()) {
            return allUnresolved(id, ins, "unreachable code", null);
        }
        List<Object> out = new ArrayList<>();
        List<TypeId> types = slots(id, ins);
        int k = 0;
        for (int i = 0; i < types.size(); i++) {
            TypeId type = types.get(i);
            List<Object> values = new ArrayList<>();
            if (k >= registers.size()) {
                values.add(unresolved("undefined register", "the call passes fewer registers than the method takes"));
            } else {
                Register value = call.before().at(registers.get(k));
                if (value.isUndefined()) {
                    values.add(unresolved("undefined register", null));
                } else {
                    for (ReachingConstants.Leaf leaf : ReachingConstants.leaves(method, value)) {
                        values.add(describe(method, leaf, type, constants));
                    }
                }
            }
            k += type.getRegisterCount();
            out.add(arg(id, ins, i, type, values));
        }
        return out;
    }

    private static Map<String, Object> unresolved(String reason, String detail) {
        Map<String, Object> row = Json.obj("kind", "unresolved", "reason", reason);
        if (detail != null) {
            row.put("detail", detail);
        }
        return row;
    }

    private static Map<String, Object> describe(AnalyzedMethod method, ReachingConstants.Leaf leaf, TypeId type,
                                                Map<FieldId, FieldDef> constants) {
        if (leaf instanceof ReachingConstants.Zero) {
            return type.isReference() ? Json.obj("kind", "null") : number(type, 0L);
        }
        if (leaf instanceof ReachingConstants.Parameter) {
            return unresolved("parameter", null);
        }
        if (leaf instanceof ReachingConstants.Undefined) {
            return unresolved("undefined register", null);
        }
        if (leaf instanceof ReachingConstants.TooDeep) {
            return unresolved("too deep", "more than " + ReachingConstants.MAX_SOURCES + " sources");
        }
        ReachingConstants.Made made = (ReachingConstants.Made) leaf;
        Instruction by = made.instruction();
        Object ref = made.reference();
        switch (made.at().opcode()) {
            case CONST_STRING, CONST_STRING_JUMBO -> {
                return Json.obj("kind", "string", "value", ref);
            }
            case CONST_4, CONST_16, CONST, CONST_HIGH16 -> {
                return number(type, (long) ((LiteralInstruction) by).getLiteral());
            }
            case CONST_WIDE_16, CONST_WIDE_32, CONST_WIDE, CONST_WIDE_HIGH16 -> {
                long v = by instanceof WideLiteralInstruction w ? w.getWideLiteral()
                        : ((LiteralInstruction) by).getLiteral();
                return number(type, v);
            }
            case CONST_CLASS -> {
                return Json.obj("kind", "class", "value", ((TypeId) ref).getName());
            }
            case NEW_ARRAY -> {
                Position fill = ReachingConstants.fill(method, made.at());
                if (fill == null || !(fill.payload() instanceof ArrayPayload payload)) {
                    return unresolved("array", "new-array " + ((TypeId) ref).getDescriptor()
                            + " not filled by fill-array-data in this method");
                }
                return array((TypeId) ref, payload);
            }
            case SGET, SGET_WIDE, SGET_OBJECT, SGET_BOOLEAN, SGET_BYTE, SGET_CHAR, SGET_SHORT -> {
                FieldId field = (FieldId) ref;
                FieldDef def = constants.get(field);
                Map<String, Object> value = def == null ? null : encoded(def.getInitialValue(), field.getType());
                if (value == null) {
                    return unresolved("field", References.key(field) + (def == null
                            ? " is not a static final field with an initial value in the input"
                            : " has an initial value of a kind not shown"));
                }
                return Json.obj("kind", "static_field", "field", References.key(field), "resolved", true,
                        "value", value);
            }
            case IGET, IGET_WIDE, IGET_OBJECT, IGET_BOOLEAN, IGET_BYTE, IGET_CHAR, IGET_SHORT -> {
                return unresolved("field", References.key((FieldId) ref));
            }
            case NEW_INSTANCE -> {
                return unresolved("new object", ((TypeId) ref).getName());
            }
            default -> {
                if (ref instanceof MethodId callee) {
                    return unresolved("return value", References.key(callee));
                }
                return unresolved("computed", by.getName());
            }
        }
    }

    /** A constant of *type*; float and double are read from their bits, as the VM does. */
    private static Map<String, Object> number(TypeId type, long v) {
        return switch (type.getShorty()) {
            case 'F' -> real("float", Float.intBitsToFloat((int) v));
            case 'D' -> real("double", Double.longBitsToDouble(v));
            case 'J' -> Json.obj("kind", "long", "value", v, "hex", "0x" + Long.toHexString(v));
            default -> Json.obj("kind", "int", "value", (int) v, "hex", "0x" + Integer.toHexString((int) v));
        };
    }

    private static Map<String, Object> real(String kind, double v) {
        // a float printed through double gets digits it does not have (0.1f as 0.10000000149011612)
        String text = kind.equals("float") ? Float.toString((float) v) : Double.toString(v);
        Map<String, Object> row = Json.obj("kind", kind, "value", Double.isFinite(v) ? Double.valueOf(text) : null);
        if (!Double.isFinite(v)) {
            row.put("text", text);
        }
        return row;
    }

    private static Map<String, Object> array(TypeId type, ArrayPayload payload) {
        int width = payload.getElementWidth();
        StringBuilder hex = new StringBuilder();
        for (Number e : payload.getArrayElements()) {
            long v = e.longValue();
            for (int b = 0; b < width; b++) { // little-endian, as the payload stores it
                hex.append(String.format("%02x", (v >>> (8 * b)) & 0xff));
            }
        }
        return Json.obj("kind", "array", "type", type.getDescriptor(), "element_width", width,
                "count", payload.getArrayElements().size(), "hex", hex.toString());
    }

    /** A static field's initial value in the shape of the other values; null for a kind not shown. */
    private static Map<String, Object> encoded(EncodedValue value, TypeId type) {
        if (value instanceof EncodedString s) {
            return Json.obj("kind", "string", "value", s.getValue());
        } else if (value instanceof EncodedInt v) {
            return number(type, v.getValue());
        } else if (value instanceof EncodedShort v) {
            return number(type, v.getValue());
        } else if (value instanceof EncodedByte v) {
            return number(type, v.getValue());
        } else if (value instanceof EncodedChar v) {
            return number(type, v.getValue());
        } else if (value instanceof EncodedBoolean v) {
            return number(type, v.getValue() ? 1 : 0);
        } else if (value instanceof EncodedLong v) {
            return Json.obj("kind", "long", "value", v.getValue(), "hex", "0x" + Long.toHexString(v.getValue()));
        } else if (value instanceof EncodedFloat v) {
            return real("float", v.getValue());
        } else if (value instanceof EncodedDouble v) {
            return real("double", v.getValue());
        } else if (value instanceof EncodedType v) {
            return Json.obj("kind", "class", "value", v.getValue().getName());
        } else if (value instanceof EncodedNull) {
            return Json.obj("kind", "null");
        }
        return null;
    }
}
