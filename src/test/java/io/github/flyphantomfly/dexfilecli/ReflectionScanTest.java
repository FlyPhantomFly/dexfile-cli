package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.Opcode;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.MethodDef;
import com.v7878.dex.immutable.MethodImplementation;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.TypeId;
import com.v7878.dex.immutable.bytecode.InstructionN0x;
import com.v7878.dex.immutable.bytecode.InstructionN1c;
import com.v7878.dex.immutable.bytecode.InstructionNv4c;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/** xrefs --reflections: which class names reach Class.forName and loadClass. */
class ReflectionScanTest {

    private static final String FOR_NAME = "Ljava/lang/Class;->forName(Ljava/lang/String;)Ljava/lang/Class;";

    /** One static method m with *params* around *body*, assembled. */
    private static Path dex(Path dir, String params, String body) throws Exception {
        Path smali = Files.writeString(dir.resolve("R.smali"), """
                .class public Lx/R;
                .super Ljava/lang/Object;
                .method public static m(%s)V
                    .registers 8
                %s
                    return-void
                .end method
                """.formatted(params, body));
        Path out = dir.resolve("r.dex");
        Commands.assemble(smali.toString(), out.toString(), null, null);
        return out;
    }

    private static Map<String, Object> scan(Path file) {
        return ReflectionScan.reflections(file.toString(), 200, null, null);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> only(Path file) {
        Map<String, Object> out = scan(file);
        assertEquals(1, out.get("total"), out.toString());
        return ((List<Map<String, Object>>) out.get("calls")).get(0);
    }

    private static void check(Map<String, Object> call, String targets, String unresolved) {
        assertEquals(targets, call.get("targets").toString());
        assertEquals(unresolved, String.valueOf(call.get("unresolved")));
    }

    @Test
    void aConstantIsResolvedInADexD8Wrote(@TempDir Path dir) throws Exception {
        Map<String, Object> call = only(Files.write(dir.resolve("d8.dex"), D8Fixture.dex()));
        check(call, "[java.util.ArrayList]", "null");
        assertEquals("fx.Main", call.get("class"));
        assertEquals(FOR_NAME, call.get("api"));
    }

    @Test
    void movesOverwritesAndCastsAreFollowed(@TempDir Path dir) throws Exception {
        check(only(dex(dir, "", """
                    const-string v0, "a.Real"
                    move-object v1, v0
                    const-string v0, "a.Decoy"
                    check-cast v1, Ljava/lang/String;
                    invoke-static {v1}, %s
                """.formatted(FOR_NAME))), "[a.Real]", "null");
    }

    @Test
    void bothArmsOfABranchAreListed(@TempDir Path dir) throws Exception {
        check(only(dex(dir, "I", """
                    if-eqz p0, :other
                    const-string v0, "a.One"
                    goto :call
                    :other
                    const-string v0, "a.Two"
                    :call
                    invoke-static {v0}, %s
                """.formatted(FOR_NAME))), "[a.One, a.Two]", "null");
    }

    @Test
    void aNameThatIsNotConstantSaysWhereItComesFrom(@TempDir Path dir) throws Exception {
        check(only(dex(dir, "Ljava/lang/String;", "    invoke-static {p0}, " + FOR_NAME)), "[]", "[a parameter]");
        check(only(dex(dir, "Ljava/lang/Object;", """
                    const-string v1, "a.Fallback"
                    if-eqz p0, :call
                    invoke-virtual {p0}, Ljava/lang/Object;->toString()Ljava/lang/String;
                    move-result-object v1
                    :call
                    invoke-static {v1}, %s
                """.formatted(FOR_NAME))), "[a.Fallback]",
                "[invoke-virtual Ljava/lang/Object;->toString()Ljava/lang/String;]");
        assertEquals(1, scan(dir.resolve("r.dex")).get("unresolved_total"));
    }

    @Test
    void theOtherOverloadAndLoadClassUseTheRightRegister(@TempDir Path dir) throws Exception {
        check(only(dex(dir, "Ljava/lang/ClassLoader;", """
                    const-string v0, "a.Three"
                    const/4 v1, 0x1
                    invoke-static {v0, v1, p0}, Ljava/lang/Class;->forName(Ljava/lang/String;ZLjava/lang/ClassLoader;)Ljava/lang/Class;
                """)), "[a.Three]", "null");
        check(only(dex(dir, "Ldalvik/system/DexClassLoader;", """
                    const-string v0, "a.Loaded"
                    invoke-virtual {p0, v0}, Ldalvik/system/DexClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
                """)), "[a.Loaded]", "null");
        check(only(dex(dir, "Ljava/lang/ClassLoader;", """
                    move-object v2, p0
                    const-string v3, "a.Ranged"
                    invoke-virtual/range {v2 .. v3}, Ljava/lang/ClassLoader;->loadClass(Ljava/lang/String;)Ljava/lang/Class;
                """)), "[a.Ranged]", "null");
    }

    /** dex009 has its own invoke instructions, which the analysis does not take. */
    @Test
    void aPreReleaseDexIsResolvedToo(@TempDir Path dir) throws Exception {
        var forName = com.v7878.dex.immutable.MethodId.of(TypeId.of("Ljava/lang/Class;"), "forName",
                ProtoId.of(TypeId.of("Ljava/lang/Class;"), TypeId.of("Ljava/lang/String;")));
        var code = new java.util.ArrayList<com.v7878.dex.immutable.bytecode.Instruction>();
        for (String name : List.of("a.First", "a.Second")) {
            code.add(InstructionN1c.of(Opcode.CONST_STRING, 0, name));
            code.add(InstructionNv4c.of(Opcode.M_INVOKE_STATIC, 1, 0, 0, 0, 0, forName));
        }
        code.add(InstructionN0x.of(Opcode.RETURN_VOID));
        var method = MethodDef.of("m", TypeId.V, List.of(), 9, 0,
                MethodImplementation.of(1, code, null, null), null);
        var cls = ClassDef.of(TypeId.of("Lx/Old;"), 1, TypeId.OBJECT, null, null, null, List.of(method), null);
        byte[] dex = DexIO.write(WriteOptions.defaultOptions().withDexVersion(DexVersion.DEX009)
                .withTargetApi(DexVersion.DEX009.getMaxApi()).withTargetForArt(false), Dex.of(cls));
        Map<String, Object> out = scan(Files.write(dir.resolve("old.dex"), dex));
        assertEquals(List.of(2, 0), List.of(out.get("total"), out.get("unresolved_total")), out.toString());
        @SuppressWarnings("unchecked")
        var calls = (List<Map<String, Object>>) out.get("calls");
        check(calls.get(0), "[a.First]", "null");
        check(calls.get(1), "[a.Second]", "null");
    }

    @Test
    void aMethodThatOnlySharesTheNameIsNotListed(@TempDir Path dir) throws Exception {
        assertEquals(0, scan(dex(dir, "", """
                    const-string v0, "a.No"
                    invoke-static {v0}, Lx/Other;->forName(Ljava/lang/String;)Ljava/lang/Class;
                    invoke-static {v0}, Lx/Other;->loadClass(Ljava/lang/String;)V
                """)).get("total"));
    }

    @Test
    void anApkNamesTheDexAndTheLimitKeepsTheCount(@TempDir Path dir) throws Exception {
        Path apk = Audit20261224Test.zipOf(dir, "app.apk", new java.util.TreeMap<>(Map.of(
                "classes.dex", D8Fixture.dex(), "classes2.dex", D8Fixture.dex())));
        Map<String, Object> out = scan(apk);
        assertEquals(2, out.get("total"));
        assertTrue(out.get("calls").toString().contains("dex=classes2.dex"), out.toString());
        Map<String, Object> none = ReflectionScan.reflections(apk.toString(), 0, null, null);
        assertEquals(List.of(2, 0, true), List.of(none.get("total"), none.get("shown"), none.get("truncated")));
        assertEquals("[java.util.ArrayList]", none.get("targets").toString());
    }

    @Test
    void itIsAModeOfItsOwn(@TempDir Path dir) throws Exception {
        String file = Files.write(dir.resolve("d8.dex"), D8Fixture.dex()).toString();
        assertThrows(Commands.UsageException.class,
                () -> Main.run(new String[]{"xrefs", file, "--reflections", "--class", "a.B"}));
    }
}
