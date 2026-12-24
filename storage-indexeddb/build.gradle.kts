plugins {
    id("mette.kmp-library")
    id("mette.wasm-target")
}

kotlin {
    sourceSets {
        wasmJsMain.dependencies {
            api(project(":protocol-core"))
            implementation(libs.kotlinx.coroutines.core)
        }
        wasmJsTest.dependencies {
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}
