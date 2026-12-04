package io.github.flyphantomfly.dexfilecli;

import com.v7878.dex.AccessFlag;
import com.v7878.dex.DexIO;
import com.v7878.dex.DexVersion;
import com.v7878.dex.ReadOptions;
import com.v7878.dex.WriteOptions;
import com.v7878.dex.builder.ClassBuilder;
import com.v7878.dex.builder.CodeBuilder;
import com.v7878.dex.immutable.ClassDef;
import com.v7878.dex.immutable.Dex;
import com.v7878.dex.immutable.ProtoId;
import com.v7878.dex.immutable.TypeId;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * F-17 (2026-12-03 review): the class-rename op matched the type id's
 * exact name only, so every ARRAY-typed occurrence kept the old class —
 * a field typed [Lcom/test/Foo; kept com/test/Foo after renaming to
 * com/test/Bar (verified live against 0.4.0: the renamed dex carried 2
 * stale com/test/Foo refs and 1 new com/test/Bar ref).
 *
 * The fix strips the array dimensions in rewriteTypeId, renames the
 * element type and re-wraps, so field types, proto params/returns,
 * const-class, check-cast, new-instance/instance-of/new-array all
 * follow the rename. Assertions read the model back (fields' types and
 * method protos), which is stronger than byte-grep.
 */
class ArrayRenameTest {

    private static final TypeId FOO = TypeId.of("Lcom/test/Foo;");
    private static final TypeId FOO_ARR = TypeId.of("[Lcom/test/Foo;");
    private static final TypeId FOO_ARR2 = TypeId.of("[[Lcom/test/Foo;");
    private static final TypeId HOLDER = TypeId.of("Lcom/test/Holder;");

    static Dex buildFixture() {
        ClassDef foo = ClassBuilder.build(FOO, cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT));
        ClassDef holder = ClassBuilder.build(HOLDER, cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withField("arr", FOO_ARR, AccessFlag.PUBLIC.value())
                .withField("deep", FOO_ARR2, AccessFlag.PUBLIC.value())
                .withMethodBody("take", ProtoId.of(TypeId.V, FOO_ARR),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 2,
                        code -> code.new_array(0, 0, FOO).return_void())
                .withMethodBody("make", ProtoId.of(FOO_ARR2),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 1,
                        code -> code.const_(0, 0).return_object(0))
                .withMethodBody("use", ProtoId.of(TypeId.V, TypeId.of("Ljava/lang/Object;")),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 3,
                        code -> code.const_class(0, FOO_ARR)
                                .check_cast(1, FOO_ARR)
                                .return_void()));
        return Dex.of(foo, holder);
    }

    private static Path fixture(@TempDir Path dir, String name) throws Exception {
        Path dexPath = dir.resolve(name);
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                buildFixture()));
        return dexPath;
    }

    private static Map<String, Object> renameFoo(Path dexPath, Path out, @TempDir Path dir)
            throws Exception {
        Path opsPath = dir.resolve("ops.json");
        Files.writeString(opsPath, Json.encode(List.of(
                Json.obj("op", "rename", "target", "class",
                        "class", "com.test.Foo", "new_name", "com.test.Bar"))),
                StandardCharsets.UTF_8);
        return Commands.patch(dexPath.toString(), opsPath.toString(), out.toString(),
                null, null, false);
    }

    private static ClassDef readBackHolder(Path dexPath) throws Exception {
        byte[] data = Files.readAllBytes(dexPath);
        var cache = DexIO.readCache(ReadOptions.defaultOptions().withTargetApi(34),
                data, 0, 0, 0);
        for (ClassDef cls : cache.getClasses()) {
            if (cls.getType().getName().equals("com.test.Holder")) {
                return cls;
            }
        }
        return null;
    }

    @Test
    void arrayTypesFollowTheRename(@TempDir Path dir) throws Exception {
        Path dexPath = fixture(dir, "arr.dex");
        Path out = dir.resolve("renamed.dex");
        Map<String, Object> result = renameFoo(dexPath, out, dir);
        ClassDef holder = readBackHolder(out);
        assertNotNull(holder, "the renamed dex reads back");

        // the array-typed FIELD follows the rename
        TypeId arrType = holder.getFields().stream()
                .filter(f -> f.getName().equals("arr")).findFirst().orElseThrow()
                .getType();
        assertEquals("[Lcom/test/Bar;", arrType.getDescriptor(),
                "the array-typed field must follow the rename: " + result);
        // raw bytes: no stale Foo reference anywhere
        String text = new String(Files.readAllBytes(out), StandardCharsets.ISO_8859_1);
        assertFalse(text.contains("com/test/Foo;"), "no stale reference remains");
    }

    @Test
    void multiDimensionalArraysFollowTheRename(@TempDir Path dir) throws Exception {
        Path dexPath = fixture(dir, "arr2.dex");
        Path out = dir.resolve("renamed2.dex");
        renameFoo(dexPath, out, dir);
        ClassDef holder = readBackHolder(out);
        assertNotNull(holder);
        TypeId deepType = holder.getFields().stream()
                .filter(f -> f.getName().equals("deep")).findFirst().orElseThrow()
                .getType();
        assertEquals("[[Lcom/test/Bar;", deepType.getDescriptor(),
                "the double-array field type must follow the rename");
    }

    @Test
    void arrayInMethodSignaturesFollowTheRename(@TempDir Path dir) throws Exception {
        Path dexPath = fixture(dir, "arr3.dex");
        Path out = dir.resolve("renamed3.dex");
        renameFoo(dexPath, out, dir);
        ClassDef holder = readBackHolder(out);
        assertNotNull(holder);
        var take = holder.getMethods().stream()
                .filter(m -> m.getName().equals("take")).findFirst().orElseThrow();
        assertEquals("[Lcom/test/Bar;", take.getParameterTypes().get(0).getDescriptor(),
                "the param proto follows the rename");
        var make = holder.getMethods().stream()
                .filter(m -> m.getName().equals("make")).findFirst().orElseThrow();
        assertEquals("[[Lcom/test/Bar;", make.getReturnType().getDescriptor(),
                "the return proto follows the rename");
    }

    @Test
    void arrayInstructionsFollowTheRename(@TempDir Path dir) throws Exception {
        Path dexPath = fixture(dir, "arr4.dex");
        Path out = dir.resolve("renamed4.dex");
        renameFoo(dexPath, out, dir);
        // const-class and check-cast in `use`, new-array in `take`
        ClassDef holder = readBackHolder(out);
        assertNotNull(holder);
        var use = holder.getMethods().stream()
                .filter(m -> m.getName().equals("use")).findFirst().orElseThrow();
        var inst = use.getImplementation().getInstructions();
        List<String> rendered = inst.stream().map(Object::toString).toList();
        assertTrue(rendered.stream().anyMatch(s -> s.contains("com/test/Bar")),
                "array instructions (const-class/check-cast/new-array) carry the "
                        + "renamed element type: " + rendered);
        assertFalse(rendered.stream().anyMatch(s -> s.contains("com/test/Foo")),
                "no array instruction keeps the old type");
    }

    @Test
    void similarNamesAreNotTouched(@TempDir Path dir) throws Exception {
        // an exact-name rename must not touch FooBar or Foo$Inner
        ClassDef fooBar = ClassBuilder.build(TypeId.of("Lcom/test/FooBar;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC).withSuperclass(TypeId.OBJECT)
                .withMethodBody("hi", ProtoId.of(TypeId.V),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 0,
                        CodeBuilder::return_void));
        ClassDef inner = ClassBuilder.build(TypeId.of("Lcom/test/Foo$Inner;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC).withSuperclass(TypeId.OBJECT)
                .withMethodBody("hi", ProtoId.of(TypeId.V),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 0,
                        CodeBuilder::return_void));
        ClassDef foo = ClassBuilder.build(FOO, cb -> cb
                .withFlags(AccessFlag.PUBLIC).withSuperclass(TypeId.OBJECT));
        Path dexPath = dir.resolve("similar.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                Dex.of(foo, fooBar, inner)));
        Path out = dir.resolve("similar_renamed.dex");
        renameFoo(dexPath, out, dir);
        byte[] data = Files.readAllBytes(out);
        var cache = DexIO.readCache(ReadOptions.defaultOptions().withTargetApi(34),
                data, 0, 0, 0);
        List<String> names = new java.util.ArrayList<>();
        cache.getClasses().forEach(c -> names.add(c.getType().getName()));
        assertTrue(names.contains("com.test.FooBar"), "FooBar is a different class");
        assertTrue(names.contains("com.test.Foo$Inner"),
                "inner classes are separate types — an exact-name rename of Foo "
                        + "does not touch them");
        assertTrue(names.contains("com.test.Bar"), "Foo itself is renamed");
        assertFalse(names.contains("com.test.Foo"), "Foo's own definition is renamed");
    }

    @Test
    void primitiveArraysAreUntouched(@TempDir Path dir) throws Exception {
        ClassDef holder = ClassBuilder.build(TypeId.of("Lcom/test/P;"), cb -> cb
                .withFlags(AccessFlag.PUBLIC)
                .withSuperclass(TypeId.OBJECT)
                .withField("bytes", TypeId.of("[B"), AccessFlag.PUBLIC.value())
                .withMethodBody("hi", ProtoId.of(TypeId.V),
                        AccessFlag.PUBLIC.value() | AccessFlag.STATIC.value(), 0,
                        CodeBuilder::return_void));
        Path dexPath = dir.resolve("prim.dex");
        Files.write(dexPath, DexIO.write(WriteOptions.defaultOptions()
                .withDexVersion(DexVersion.DEX035).withTargetApi(21).withTargetForArt(true),
                Dex.of(holder)));
        Path out = dir.resolve("prim_renamed.dex");
        renameFoo(dexPath, out, dir);
        byte[] data = Files.readAllBytes(out);
        var cache = DexIO.readCache(ReadOptions.defaultOptions().withTargetApi(34),
                data, 0, 0, 0);
        for (ClassDef cls : cache.getClasses()) {
            if (cls.getType().getName().equals("com.test.P")) {
                assertEquals("[B", cls.getFields().first().getType().getDescriptor(),
                        "a primitive array type is untouched");
                return;
            }
        }
        fail("fixture class missing");
    }
}
