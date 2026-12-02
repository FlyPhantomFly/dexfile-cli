import com.github.jengelman.gradle.plugins.shadow.tasks.ShadowJar

plugins {
    java
    id("com.gradleup.shadow") version "9.6.1"
}

group = "io.github.flyphantomfly"
version = "0.3.0"

repositories {
    mavenCentral()
}

dependencies {
    // Vendored upstream dev @ b0a4837 (unreleased: lambda opcodes, Opcode.candidates) —
    // see vendor/README.md; revert to Maven pins when upstream tags the next release.
    implementation(files("vendor/DexFile-b0a4837.jar", "vendor/Smali-b0a4837.jar"))
    // runtime deps the vendored POMs don't carry (files() deps resolve nothing transitively)
    implementation("io.github.vova7878:AndroidMisc:v1.0.1")
    implementation("org.antlr:antlr4-runtime:4.13.2")
    testImplementation(platform("org.junit:junit-bom:5.10.2"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.test {
    useJUnitPlatform()
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

// This CLI compiles with whatever JDK runs Gradle and targets release 17
// bytecode — no toolchain provisioning or toolchain resolution needed.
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
}
