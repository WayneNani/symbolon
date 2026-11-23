// Symbolon for Android (AP 3.4, docs/android.md). Plugins and libraries come only from Google's Maven repository
// and Maven Central; every artifact is checked against gradle/verification-metadata.xml.
pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "symbolon-android"
include(":app")
