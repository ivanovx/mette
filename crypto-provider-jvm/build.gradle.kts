plugins {
    id("mette.kmp-library")
    id("mette.maven-publish")
}

kotlin {
    sourceSets {
        jvmMain.dependencies {
            api(project(":crypto-core"))
            implementation(libs.bouncycastle.prov)
        }
        jvmTest.dependencies {
            implementation(project(":crypto-conformance"))
        }
    }
}
