package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexVersion;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.smali.SmaliIO;
import io.github.flyphantomfly.dexfilecli.Commands.UsageException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static io.github.flyphantomfly.dexfilecli.DexInput.*;
import static io.github.flyphantomfly.dexfilecli.DexOutput.*;
import static io.github.flyphantomfly.dexfilecli.OdexGuard.*;

/** The assemble subcommand. */
final class AssembleCommand {

    private AssembleCommand() {
    }

    static Map<String, Object> assemble(String smaliPath, String outPath, Integer apiOverride,
                                        String era) {
        String smali;
        try {
            smali = Files.readString(Path.of(smaliPath), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UsageException("cannot read '" + smaliPath + "': " + DexInput.ioReason(e));
        }
        return assembleText(smali, outPath, smaliPath, apiOverride, era);
    }

    static Map<String, Object> assembleText(String smali, String outPath, String label, Integer apiOverride,
                                            String era) {
        ClassDef cls;
        try {
            cls = SmaliIO.parseClass(smali);
        } catch (RuntimeException e) {
            throw new UsageException("smali parse failed for '" + label + "': " + e.getMessage());
        }
        DexVersion target = parseVersion("035");
        if (apiOverride != null) {
            target = DexVersion.forApi(apiOverride);
        }
        String path = outPath != null ? outPath : defaultOut(label, ".dex");
        // A6 + N4: assemble routes through writeDex like every other writer —
        // the constraint failure maps to an honest invalid_dex (exit 4) with
        // the era hint, and a 64K-limit failure maps to a usage error
        // (reproduced at 0.3.0: 'assemble Ide.smali --api 26' leaked the raw
        // 'Constraints for opcode INVOKE_DIRECT_EMPTY' as kind=unexpected).
        WriteOpts wo = writeOptionsEx(target, apiOverride, era);
        writeDex(path, wo.opts(), Dex.of(cls), target, List.of(), List.of(), "assemble");
        return Json.obj(
                "out", path,
                "class", cls.getType().getName(),
                "methods", cls.getMethods().size(),
                "fields", cls.getFields().size(),
                "version", target.name());
    }
}
