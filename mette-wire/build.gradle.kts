plugins {
    id("mette.kmp-library")
    id("mette.maven-publish")
    id("mette.wasm-target")
}

// Wire форматът: превежда домейн моделите в байтове и строго парсва недоверени байтове.
kotlin {
    sourceSets {
        all {
            languageSettings.optIn("org.mette.protocol.InternalMetteApi")
        }
        commonMain.dependencies {
            api(project(":mette-domain"))
        }
        jvmTest.dependencies {
            implementation(project(":crypto-provider-jvm"))
            implementation(libs.jazzer.junit)
        }
    }
}
