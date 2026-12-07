plugins {
    id("passwords.jvm.library")
}

dependencies {
    // PasskeyNames and PassEntry: where passkeys live and how an entry reads.
    api(projects.core.store)
    implementation(libs.bouncycastle.bcprov)
    implementation(libs.kotlinx.serialization.json)

    testImplementation(libs.junit)
    testImplementation(libs.truth)
}
