plugins {
    id("mette.kmp-library")
    id("mette.maven-publish")
    id("mette.wasm-target")
}

kotlin {
    sourceSets {
        all {
            languageSettings.optIn("org.mette.protocol.InternalMetteApi")
        }
        commonMain.dependencies {
            api(project(":mette-wire"))
            implementation(libs.kotlinx.coroutines.core)
        }
        commonTest.dependencies {
            // Интеграционните тестове на engine-а минават през трайните стореве.
            implementation(project(":mette-storage"))
            implementation(libs.kotlinx.coroutines.test)
        }
        jvmTest.dependencies {
            implementation(project(":crypto-provider-jvm"))
        }
    }
}

// Общите тестове на engine-а се изпълняват и на Wasm (Node) с libsodium провайдъра.
if (providers.gradleProperty("mette.wasm").orNull != "false") {
    kotlin {
        sourceSets {
            wasmJsTest.dependencies {
                implementation(project(":crypto-provider-wasm"))
            }
        }
    }
}
