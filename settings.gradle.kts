pluginManagement {
    includeBuild("build-logic")
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}

dependencyResolutionManagement {
    // PREFER_PROJECT, а не FAIL_ON_PROJECT_REPOS: Kotlin/Wasm добавя в КОРЕНА свой репозиторий за изтегляне на Node.js
    // (https://nodejs.org/dist). Модулите без собствени репозитории ползват тези от settings.
    repositoriesMode.set(RepositoriesMode.PREFER_PROJECT)
    repositories {
        mavenCentral()
    }
}

rootProject.name = "mette"

include(":crypto-core")
include(":mette-domain")
include(":mette-wire")
include(":crypto-provider-jvm")
include(":mette-application")
include(":mette-storage")
include(":storage-sqldelight")
include(":crypto-conformance")
include(":backend-java")

// Модулите само за браузър (Kotlin/Wasm). Изключват се с -Pmette.wasm=false.
if (providers.gradleProperty("mette.wasm").orNull != "false") {
    include(":crypto-provider-wasm")
    include(":storage-indexeddb")
}
