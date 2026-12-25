plugins {
    id("org.jetbrains.kotlin.multiplatform") version "2.5.0" apply false
}

allprojects {
    group = "org.mette"
    version = "0.0.1"
}

tasks.register("publishJvmLibrariesToMavenLocal") {
    group = "publishing"
    description = "Publishes backend-java and its JVM dependency modules to Maven Local."
    dependsOn(
        ":crypto-core:publishToMavenLocal",
        ":crypto-provider-jvm:publishToMavenLocal",
        ":mette-domain:publishToMavenLocal",
        ":mette-wire:publishToMavenLocal",
        ":mette-application:publishToMavenLocal",
        ":mette-storage:publishToMavenLocal",
        ":backend-java:publishToMavenLocal",
    )
}
