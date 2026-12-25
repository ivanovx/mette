plugins {
    id("mette.kmp-library")
    id("mette.maven-publish")
    id("mette.wasm-target")
}

// Адаптери на портовете от :mette-application: трайни стореве върху BlobStore (с криптиране в покой) и
// in-memory стореве. Платформените BlobStore бекенди са в :storage-sqldelight и :storage-indexeddb.
kotlin {
    sourceSets {
        all {
            languageSettings.optIn("org.mette.protocol.InternalMetteApi")
        }
        commonMain.dependencies {
            api(project(":mette-application"))
            implementation(libs.kotlinx.coroutines.core)
        }
        commonTest.dependencies {
            implementation(libs.kotlinx.coroutines.test)
        }
        jvmTest.dependencies {
            implementation(project(":crypto-provider-jvm"))
        }
    }
}
