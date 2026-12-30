plugins {
    id("com.android.application") version "8.9.2"
    id("org.jetbrains.kotlin.android") version "2.1.21"
}

android {
    namespace = "dev.wayline.app"
    compileSdk = 35
    ndkVersion = "28.2.13676358"
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    defaultConfig {
        applicationId = "dev.wayline.app"
        minSdk = 29
        targetSdk = 35
        versionCode = 902
        versionName = "0.9.2"
        ndk { abiFilters += "arm64-v8a" }
    }
    sourceSets["main"].apply {
        manifest.srcFile("AndroidManifest.xml")
        java.setSrcDirs(listOf("src"))
        res.setSrcDirs(listOf("generated/res"))
        assets.setSrcDirs(listOf("generated/assets"))
        jniLibs.setSrcDirs(listOf("generated/jniLibs"))
    }
}

dependencies {
    implementation(files("generated/nsh.aar"))
}
