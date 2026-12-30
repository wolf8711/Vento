import java.time.Instant

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Android upgrade identity follows the source revision, not repeated semantic version names.
val buildEpoch = System.getenv("VENTO_BUILD_EPOCH_SECONDS")?.toLongOrNull() ?: runCatching {
    providers.exec {
        commandLine("git", "show", "-s", "--format=%ct", "HEAD")
    }.standardOutput.asText.get().trim().toLong()
}.getOrElse { Instant.now().epochSecond }
val buildVersionCode = buildEpoch - 1577836800L // 2020-01-01 UTC
require(buildVersionCode in 1L..2_100_000_000L) { "Invalid Vento build version code: $buildVersionCode" }

// CI emulator installs a separate x86_64, release-optimized test APK; the shipped APK stays ARM64.
val runtimeSmoke = System.getenv("VENTO_RUNTIME_SMOKE") == "true"
val smokeApi = if (runtimeSmoke) {
    (System.getenv("VENTO_RUNTIME_SMOKE_API") ?: "33").toInt().also {
        require(it in setOf(29, 30, 33, 34, 36)) { "Unsupported smoke API: $it" }
    }
} else 33

android {
    testBuildType = if (runtimeSmoke) "release" else "debug"
    if (runtimeSmoke) {
        testOptions {
            animationsDisabled = true
            managedDevices {
                localDevices {
                    create("smokeApi$smokeApi") {
                        device = "Pixel 2"
                        apiLevel = smokeApi
                        testedAbi = "x86_64"
                        systemImageSource = "aosp"
                    }
                }
            }
        }
    }
    namespace = "com.vento.vpn"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.vento.vpn"
        minSdk = 24
        targetSdk = 35
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        val releaseVersion = System.getenv("VENTO_VERSION_NAME") ?: "0.1.3"
        versionCode = buildVersionCode.toInt()
        versionName = releaseVersion
        val ciRunNumber = System.getenv("GITHUB_RUN_NUMBER")?.toIntOrNull() ?: 0
        buildConfigField("int", "CI_RUN_NUMBER", ciRunNumber.toString())
        buildConfigField("boolean", "NATIVE_PROVIDER_RUNTIME_FIXTURE",
            (runtimeSmoke && System.getenv("VENTO_NATIVE_PROVIDER_RUNTIME_FIXTURE") == "true").toString())
    }

    // Publish a single ARM64 APK. The supported Samsung SM-A325F uses arm64-v8a.
    // Avoid producing unnecessary ABI variants for this device-focused release.
    splits {
        abi {
            isEnable = true
            reset()
            include(if (runtimeSmoke) "x86_64" else "arm64-v8a")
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
            // CI debug APKs use the same persistent certificate as releases,
            // so Android can install every update over the previous build.
            val keystorePath = System.getenv("VENTO_KEYSTORE_PATH")
            if (!keystorePath.isNullOrBlank()) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        release {
            signingConfig = signingConfigs.getByName(if (runtimeSmoke) "debug" else "release")
            isMinifyEnabled = true
            isShrinkResources = true
            // Compiler-only enum referenced by Error Prone annotations in androidTest.
            // Keep the exception exclusively in the test APK, not the shipped APK.
            testProguardFile("proguard-test.pro")
            // Instrumentation and target APK share AndroidX dependencies: keep the
            // runner's tracing entry points in the emulator target only.
            if (runtimeSmoke) proguardFile("proguard-runtime-smoke.pro")
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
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
    // Safe YAML parsing for Clash/Mihomo profile imports.
    implementation("org.yaml:snakeyaml:2.4")
    // DNS-pinned HTTPS subscription fetching; every resolved address is checked before connect.
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation(platform("androidx.compose:compose-bom:2025.10.00"))
    implementation("androidx.activity:activity-compose:1.12.0")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.animation:animation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.work:work-runtime-ktx:2.10.1")
    implementation("com.google.android.gms:play-services-code-scanner:16.1.0")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")

    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")

    testImplementation("junit:junit:4.13.2")
    if (runtimeSmoke) implementation("androidx.tracing:tracing:1.2.0")
    androidTestImplementation("androidx.tracing:tracing:1.2.0")
    androidTestImplementation("androidx.test:runner:1.6.2")
    androidTestImplementation("androidx.test.ext:junit:1.2.1")
    androidTestImplementation("androidx.test.uiautomator:uiautomator:2.3.0")
    // AndroidX Test references these compile-time annotations in the optimized test APK.
    androidTestImplementation("com.google.errorprone:error_prone_annotations:2.36.0")
    // Use a real JSON implementation in local JVM tests; Android SDK org.json stubs throw "Method ... not mocked".
    testImplementation("org.json:json:20250517")

    debugImplementation("androidx.compose.ui:ui-tooling")
}


tasks.withType<Test>().configureEach {
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        showStandardStreams = true
    }
}

