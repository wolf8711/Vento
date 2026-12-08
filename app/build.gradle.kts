plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.vento.vpn"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.vento.vpn"
        minSdk = 24
        targetSdk = 35
        val releaseVersion = System.getenv("VENTO_VERSION_NAME") ?: "0.1.0"
        val versionParts = releaseVersion.split(".").mapNotNull { it.toIntOrNull() }
        versionCode = if (versionParts.size >= 3) {
            versionParts[0] * 1_000_000 + versionParts[1] * 1_000 + versionParts[2]
        } else {
            (System.getenv("GITHUB_RUN_NUMBER") ?: "1").toInt()
        }
        versionName = releaseVersion
    }

    // Build a separate APK per CPU architecture. A universal APK bundled four
    // large libbox.so binaries (ARM + x86) and exceeded 330 MiB. Device users
    // should download only the matching APK; Samsung SM-A325F uses arm64-v8a.
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
            isUniversalApk = false
        }
    }

    signingConfigs {
        create("release") {
            val keystorePath = System.getenv("VENTO_KEYSTORE_PATH")
            if (!keystorePath.isNullOrBlank()) {
                storeFile = file(keystorePath)
                storePassword = System.getenv("VENTO_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("VENTO_KEY_ALIAS")
                keyPassword = System.getenv("VENTO_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        debug {
            // Keep debug builds easy to inspect and profile.
        }
        release {
            signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
        // java.util.Base64 is used by VMess/subscription parsing and is absent
        // from Android API 24-25 unless Java API desugaring is enabled.
        isCoreLibraryDesugaringEnabled = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    implementation(files("libs/libbox-1.14.7-lx.48.aar"))
    implementation(platform("androidx.compose:compose-bom:2025.10.00"))
    implementation("androidx.activity:activity-compose:1.12.0")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.animation:animation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")

    testImplementation("junit:junit:4.13.2")
    // Use a real JSON implementation in local JVM tests; Android SDK org.json stubs throw "Method ... not mocked".
    testImplementation("org.json:json:20250517")

    debugImplementation("androidx.compose.ui:ui-tooling")
}
