// The app module (AP 3.4, docs/android.md). The core is the library that `make android-aar` binds with gomobile
// into libs/symbolon-core.aar (not committed); every other dependency is listed with its reason in
// gradle/libs.versions.toml and docs/android.md.
plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

android {
    namespace = "space.symbolon.android"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "space.symbolon.android"
        // Android 14: Credential Manager providers and one code path for every version; Android 11 and 12 get no
        // security updates any more.
        minSdk = 34
        targetSdk = 37
        versionCode = 2
        versionName = "0.2.0"
        // Instrumentation tests on the emulator (src/androidTest, make android-emulator-test, docs/android.md).
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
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
        // AppLinksAutoVerify fetches https://<host>/.well-known/assetlinks.json at build time: a network access that
        // makes the build depend on a third party's server (and fails until the domain serves the file, OI-12). The
        // association is checked on the device instead (docs/android.md, manual check 16).
        disable += setOf("GradleDependency", "NewerVersionAvailable", "AndroidGradlePluginVersion",
            "OldTargetApi", "SyntheticAccessor", "UnknownNullness", "ConvertToWebp", "CredentialDependency",
            "ObsoleteLintCustomCheck", "AppLinksAutoVerify")
        lintConfig = file("lint.xml")
    }

    testOptions {
        unitTests.isReturnDefaultValues = false
    }

    // The in-memory backend of the view-model tests also drives the Compose tests on the emulator.
    sourceSets {
        getByName("test").kotlin.directories.add("src/sharedTest/kotlin")
        getByName("androidTest").kotlin.directories.add("src/sharedTest/kotlin")
        getByName("androidTest").assets.directories.add("../../spec/test-vectors")
    }
}

kotlin {
    compilerOptions {
        allWarningsAsErrors = true
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

// The unit tests read these files of the repository; without them as inputs, Gradle skips the tests when only they change.
tasks.withType<Test>().configureEach {
    inputs.files(fileTree("../../ui/src/backend") { include("*.json") }, fileTree("../../mobile/testdata"),
        fileTree("../../spec/test-vectors"))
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
    // Inline suggestions in the keyboard (spec/04 AF-9): InlineSuggestionUi builds the slice in the format the
    // platform's renderer reads (the renderer uses the same library). Only androidx.core as a dependency; Compose
    // brings 1.0.0 of it already.
    implementation(libs.androidx.autofill)
    // QR codes of the pairing (spec/05 PR-9): ZXing's core library, pure Java without dependencies; the camera is the
    // platform's Camera2 API (no camera library).
    implementation(libs.zxing.core)
    // The JSON documents of the core (core/Backend.kt): the compiler plugin writes the serializers, no reflection.
    implementation(libs.kotlinx.serialization.json)

    testImplementation(libs.junit)
    testImplementation(libs.kotlinx.coroutines.test)

    // Instrumentation tests (emulator): Compose UI tests with the accessibility checks (ATF), the AndroidX runner.
    // ui-test-manifest puts an empty ComponentActivity into the debug APK only (not exported, src/debug).
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.compose.ui.test.junit4.accessibility)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
    // Compose's test library brings Espresso 3.5.0, which injects input through InputManager.getInstance (gone in
    // Android 17); 3.7.0 uses InputManagerGlobal.
    androidTestImplementation(libs.androidx.test.espresso.core)
    debugImplementation(platform(libs.androidx.compose.bom))
    debugImplementation(libs.androidx.compose.ui.test.manifest)
}
