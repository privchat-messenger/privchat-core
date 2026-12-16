// Every module lives in its own repository and keeps its path in the tree.
// ./get-sources.sh lays the ones you ask for over this one; only the modules
// that are present are built, so the desktop app and the bot need no Android SDK.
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

rootProject.name = "PrivChat"
for (module in listOf("nucleo", "app", "demonio", "escritorio", "escritorio-app")) {
    if (file("$module/build.gradle.kts").isFile) include(":$module")
}
