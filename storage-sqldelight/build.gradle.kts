plugins {
    id("mette.kmp-library")
    alias(libs.plugins.sqldelight)
}

kotlin {
    sourceSets {
        commonMain.dependencies {
            api(project(":protocol-core"))
            implementation(libs.kotlinx.coroutines.core)
            implementation(libs.sqldelight.runtime)
        }
        // За Android/native добави съответните таргети и драйвери:
        // androidMain: app.cash.sqldelight:android-driver, nativeMain: app.cash.sqldelight:native-driver
        jvmMain.dependencies {
            implementation(libs.sqldelight.sqlite.driver)
        }
        commonTest.dependencies {
            implementation(libs.kotlinx.coroutines.test)
        }
    }
}

sqldelight {
    databases {
        create("BlobDatabase") {
            packageName.set("org.mette.storage.sql")
        }
    }
}
