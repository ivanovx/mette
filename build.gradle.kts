plugins {
    id("org.jetbrains.kotlin.multiplatform") version "2.4.21" apply false
}

allprojects {
    group = "dev.starken.e2ee"
    version = "0.0.1"
}

tasks.register("publishJvmLibrariesToMavenLocal") {
    group = "publishing"
    description = "Publishes backend-java and its JVM dependency modules to Maven Local."
    dependsOn(
        ":crypto-core:publishToMavenLocal",
        ":crypto-provider-jvm:publishToMavenLocal",
        ":protocol-core:publishToMavenLocal",
        ":backend-java:publishToMavenLocal",
    )
}
