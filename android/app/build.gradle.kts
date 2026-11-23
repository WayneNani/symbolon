// The app module (AP 3.4, docs/android.md). The core is the library that `make android-aar` binds with gomobile
// into libs/symbolon-core.aar (not committed); every other dependency is listed with its reason in
// gradle/libs.versions.toml and docs/android.md.
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "tools.symbolon.android"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "tools.symbolon.android"
        // Android 11: BiometricPrompt with device credential and a CryptoObject, per-use Keystore authentication
        // (setUserAuthenticationParameters), inline autofill suggestions.
        minSdk = 30
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"
        // The ABIs the core is bound for (make android-aar); without the filter, libraries would add x86 and the
        // app would start there without the core.
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            // Unsigned: release signing happens outside this build (OI-90). No VCS stamp in the APK (reproducible).
            vcsInfo.include = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = false
        resValues = false
        aidl = false
        shaders = false
    }

    packaging {
        resources {
            excludes += setOf("META-INF/*.version", "META-INF/**/LICENSE*", "kotlin/**", "DebugProbesKt.bin")
        }
    }

    dependenciesInfo {
        // No signing block with dependency metadata encrypted for Google (it cannot be verified by others).
        includeInApk = false
        includeInBundle = false
    }

    lint {
        // Security checks fail the build; so does every other warning, except the checks that only report newer
        // versions (they change without a change here; Renovate proposes updates).
        warningsAsErrors = true
        abortOnError = true
        checkAllWarnings = true
        checkReleaseBuilds = true
        // CredentialDependency asks for credentials-play-services-auth, which only a caller of Credential Manager
        // on Android 13 and older needs; the app is a provider. ObsoleteLintCustomCheck reports lint checks of a
        // library (lifecycle) built for an older lint, which lint then skips; nothing in this app.
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion",
            "OldTargetApi", "SyntheticAccessor", "UnknownNullness", "ConvertToWebp", "CredentialDependency",
            "ObsoleteLintCustomCheck")
        lintConfig = file("lint.xml")
    }

    testOptions {
        unitTests.isReturnDefaultValues = false
    }
}

kotlin {
    compilerOptions {
        allWarningsAsErrors = true
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencyLocking {
    lockAllConfigurations()
}

dependencies {
    implementation(files("libs/symbolon-core.aar"))
    implementation(libs.androidx.activity.compose)
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.credentials)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)
}
