package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.smali.SmaliIO;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import static io.github.flyphantomfly.dexfilecli.DexInput.*;

/** The disassemble subcommand: the smali of one class or of its methods of one name. */
final class DisassembleCommand {

    private DisassembleCommand() {
    }

    static Map<String, Object> disassemble(String input, String classArg, String method, String descriptor,
                                           String outPath, Integer apiOverride, String era) {
        if (descriptor != null && method == null) {
            throw new UsageException("--descriptor needs --method");
        }
        FoundClass found = findClass(input, classArg, apiOverride, era);
        ClassDef cls = found.cls();
        Map<String, Object> out = found.unit().label(Json.obj("class", cls.getType().getName(),
                "dex_version", found.unit().rr().version().name()));
        String smali;
        if (method == null) {
            smali = SmaliIO.printClass(cls);
        } else {
            List<String> texts = new ArrayList<>();
            List<Object> signatures = new ArrayList<>();
            for (MethodDef m : cls.getMethods()) {
                if (m.getName().equals(method)
                        && (descriptor == null || m.getProto().getDescriptor().equals(descriptor))) {
                    texts.add(SmaliIO.printMethod(m));
                    signatures.add(m.getName() + m.getProto().getDescriptor());
                }
            }
            if (texts.isEmpty()) {
                throw new UsageException("class '" + cls.getType().getName() + "' has no method '" + method
                        + (descriptor == null ? "" : descriptor) + "'; it has: " + String.join(", ",
                        cls.getMethods().stream().map(m -> m.getName() + m.getProto().getDescriptor())
                                .limit(40).toList()));
            }
            out.put("methods", signatures);
            smali = String.join("\n", texts);
        }
        if (outPath != null) {
            DexOutput.writeFile(outPath, smali.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            out.put("out", outPath);
        } else {
            out.put("smali", smali);
        }
        out.put("lines", smali.lines().count());
        return out;
    }
}
