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
