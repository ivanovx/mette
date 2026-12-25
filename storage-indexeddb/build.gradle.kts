plugins {
    id("mette.kmp-library")
    id("mette.wasm-target")
}

kotlin {
    sourceSets {
        wasmJsMain.dependencies {
            api(project(":mette-storage"))
            implementation(libs.kotlinx.coroutines.core)
        }
        wasmJsTest.dependencies {
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}
