plugins {
    id("passwords.jvm.library")
    // reloj's payload is a @Serializable class on both sides, so the bytes match the watch's own encoder.
    alias(libs.plugins.kotlin.serialization)
}

dependencies {
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.zxcvbn)

    testImplementation(libs.junit)
    testImplementation(libs.truth)
}
