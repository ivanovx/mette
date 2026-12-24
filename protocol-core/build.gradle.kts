plugins {
    id("mette.kmp-library")
    id("mette.maven-publish")
    id("mette.wasm-target")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            api(project(":crypto-core"))
            implementation(libs.kotlinx.coroutines.core)
        }
        commonTest.dependencies {
            implementation(libs.kotlinx.coroutines.test)
        }
        jvmTest.dependencies {
            implementation(project(":crypto-provider-jvm"))
            implementation(libs.jazzer.junit)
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
