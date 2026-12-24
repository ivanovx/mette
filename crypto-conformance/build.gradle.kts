plugins {
    id("mette.kmp-library")
    id("mette.wasm-target")
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            api(project(":crypto-core"))
            // Проверките ползват kotlin.test; провайдърите ги викат от собствените си тестове.
            api(kotlin("test"))
        }
    }
}
