plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.kotlin.jvm) apply false
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.compose.compiler) apply false
    alias(libs.plugins.ksp) apply false
    alias(libs.plugins.hilt) apply false
    alias(libs.plugins.ktlint)
}

subprojects {
    // autofill-parser is vendored unchanged and keeps upstream's style.
    if (name != "autofill-parser") apply(plugin = "org.jlleitschuh.gradle.ktlint")
}

// Dagger 2.61 reads Kotlin metadata with kotlin-metadata-jvm 2.3, which stops
// at metadata 2.4 ("maximum supported version is 2.4.0"). The processors get
// the version that matches the compiler. Remove when Dagger brings it itself.
val kotlinVersion: String = libs.versions.kotlin.get()
subprojects {
    configurations.configureEach {
        resolutionStrategy.eachDependency {
            if (requested.group == "org.jetbrains.kotlin" && requested.name == "kotlin-metadata-jvm") {
                useVersion(kotlinVersion)
                because("Dagger's own copy cannot read the metadata of this Kotlin version")
            }
        }
    }
}
