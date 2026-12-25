plugins {
    id("mette.kmp-library")
    id("mette.maven-publish")
    id("mette.wasm-target")
}

// Чистият домейн: ratchet, handshake, ключове, акаунт, доверие и каноничните им кодирания.
// Зависи само от договорите на криптографията; без storage, транспорт и корутини.
kotlin {
    sourceSets {
        all {
            languageSettings.optIn("org.mette.protocol.InternalMetteApi")
        }
        commonMain.dependencies {
            api(project(":crypto-core"))
        }
        jvmTest.dependencies {
            implementation(project(":crypto-provider-jvm"))
        }
    }
}
