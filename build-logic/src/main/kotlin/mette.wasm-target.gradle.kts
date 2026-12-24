import org.jetbrains.kotlin.gradle.ExperimentalWasmDsl

plugins {
    id("org.jetbrains.kotlin.multiplatform")
}

val enableBrowserTests = providers.gradleProperty("mette.wasm.browserTests").map(String::toBoolean).orElse(false)

// Kotlin/Wasm (wasmJs) таргет за браузърния клиент. Изключва се с -Pmette.wasm=false (напр. на CI без Node).
if (providers.gradleProperty("mette.wasm").orNull != "false") {
    kotlin {
        @OptIn(ExperimentalWasmDsl::class)
        wasmJs {
            // Node тестовете не изискват браузър; browser tests се включват изрично чрез Gradle property.
            nodejs()
            browser {
                testTask { enabled = enableBrowserTests.get() }
            }
        }
    }
}
