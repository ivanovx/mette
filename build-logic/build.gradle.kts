plugins {
    `kotlin-dsl`
}

dependencies {
    implementation(libs.kotlin.gradle.plugin)
}

java {
    toolchain.languageVersion.set(JavaLanguageVersion.of(27))
}

tasks.withType<JavaCompile>().configureEach {
    options.release.set(26)
}

tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>().configureEach {
    compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_26)
}
