package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.Opcode;
import com.v7878.dex.ReadOptions;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.builder.ClassBuilder;
import com.v7878.dex.builder.CodeBuilder;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.MethodId;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.immutable.bytecode.Instruction;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Part D: the lambda chain — a dex carrying the Android 7.x experimental
 * lambda opcodes (CREATE_LAMBDA / BOX_LAMBDA / UNBOX_LAMBDA, valid at api
 * 24-25 with lambda instructions enabled) survives a convert round trip.
 * Expected to pass at 0.3.0 (the vendored DexFile dev build carries the
 * lambda opcodes); if this fails it is a new finding, not a regression of
 * an audit item.
 */
class LambdaChainTest {

    private static MethodId bodyId() {
        return MethodId.of(TypeId.of("Lcom/lam/L;"), "body", ProtoId.of(TypeId.V));
    }

    static Dex buildLambdaDex() {
        int flags = AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value();
        ClassDef c = ClassBuilder.build(TypeId.of("Lcom/lam/L;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withMethodBody("make", ProtoId.of(TypeId.of("Ljava/lang/Object;")), flags, 2,
                        code -> code.f21c(Opcode.CREATE_LAMBDA, 0, bodyId())
                                .return_object(0))
                .withMethodBody("round", ProtoId.of(TypeId.of("Ljava/lang/Object;")), flags, 4,
                        code -> code.f21c(Opcode.CREATE_LAMBDA, 0, bodyId())
                                .f22x(Opcode.BOX_LAMBDA, 2, 0)
                                .f22c(Opcode.UNBOX_LAMBDA, 0, 2, TypeId.of("Lcom/lam/Lambda;"))
                                .return_object(0))
                .withMethodBody("body", ProtoId.of(TypeId.V), flags, 0, CodeBuilder::return_void));
        return Dex.of(c);
    }

    /** The opcode names of every instruction in every method of the dex. */
    static Set<String> opcodeNames(byte[] dexBytes) {
        Dex dex = DexIO.read(ReadOptions.defaultOptions().withTargetApi(24)
                .withTargetForArt(true).withLambdaInstructions(true), dexBytes, 0, 0);
        Set<String> names = new HashSet<>();
        for (ClassDef cls : dex.getClasses()) {
            for (var m : cls.getMethods()) {
                if (m.getImplementation() == null) {
                    continue;
                }
                for (Instruction ins : m.getImplementation().getInstructions()) {
                    names.add(ins.getOpcode().name());
                }
            }
        }
        return names;
    }

    @Test
    void lambdaOpcodesSurviveConvert(@TempDir Path dir) throws Exception {
        byte[] original = DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX037).withTargetApi(24).withTargetForArt(true)
                .withLambdaInstructions(true), buildLambdaDex());
        Set<String> before = opcodeNames(original);
        assertTrue(before.contains("CREATE_LAMBDA"), "fixture carries create-lambda: " + before);
        assertTrue(before.contains("BOX_LAMBDA"), "fixture carries box-lambda: " + before);
        assertTrue(before.contains("UNBOX_LAMBDA"), "fixture carries unbox-lambda: " + before);

        Path in = dir.resolve("lam.dex");
        Files.write(in, original);
        Path out = dir.resolve("lam-converted.dex");
        Map<?, ?> result = Commands.convert(in.toString(), "037", out.toString(), 24, null, false);
        assertNotNull(result);

        Set<String> after = opcodeNames(Files.readAllBytes(out));
        assertTrue(after.contains("CREATE_LAMBDA"), "create-lambda survives: " + after);
        assertTrue(after.contains("BOX_LAMBDA"), "box-lambda survives: " + after);
        assertTrue(after.contains("UNBOX_LAMBDA"), "unbox-lambda survives: " + after);
    }
}
