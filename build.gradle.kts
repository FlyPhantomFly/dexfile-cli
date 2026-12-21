import com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar

plugins {
    java
    id("com.gradleup.shadow") version "9.6.1"
}

group = "io.github.flyphantomfly"
version = "0.6.3"

repositories {
    mavenCentral()
}

dependencies {
    // Vendored upstream dev @ 5f12c35 (released as v1.8.0: dex007/012 read+write,
    // milestone writing, version-aware candidates) — see vendor/README.md;
    // the revert to Maven pins is the next change.
    implementation(files("vendor/DexFile-5f12c35.jar", "vendor/Smali-5f12c35.jar"))
    // runtime deps the vendored POMs don't carry (files() deps resolve nothing transitively)
    implementation("io.github.vova7878:AndroidMisc:v1.0.1")
    implementation("org.antlr:antlr4-runtime:4.13.2")
    testImplementation(platform("org.junit:junit-bom:5.10.2"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.processResources {
    val build = mapOf("version" to project.version.toString(), "dexfile" to "5f12c35")
    inputs.properties(build)
    filesMatching("**/build.properties") { expand(build) }
}

tasks.test {
    useJUnitPlatform()
}

java {
    // Release jars reproduce only under JDK 17: javac 21 emits different
    // class files. Pin the toolchain so the launcher JDK does not decide the
    // jar; Gradle auto-detects an installed JDK 17.
    toolchain {
        languageVersion = JavaLanguageVersion.of(17)
    }
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 17
    options.encoding = "UTF-8"
}

tasks.withType<ShadowJar>().configureEach {
    archiveBaseName = "dexfile-cli"
    archiveClassifier = ""
    archiveVersion = ""
    manifest {
        attributes["Main-Class"] = "io.github.flyphantomfly.dexfilecli.Main"
    }
    mergeServiceFiles()
    // the repository LICENSE (with its Third-party components section,
    // which META-INF/NOTICE.md refers to) must ship inside the jar
    from("LICENSE") { into("META-INF") }

    // Reproducible artifact: fixed entry timestamps (1980-01-01) and stable
    // entry order, set EXPLICITLY so determinism does not depend on the
    // shadow plugin's defaults surviving an upgrade. A clean rebuild of a
    // tagged release reproduces the released artifact's sha256 byte-for-byte
    // (the README lists the releases checked).
    // Cross-machine caveats: build on Linux (the zip "made by" platform byte
    // differs on Windows builds); the Java 17 toolchain compiles the classes,
    // and entry data is deterministic.
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}
