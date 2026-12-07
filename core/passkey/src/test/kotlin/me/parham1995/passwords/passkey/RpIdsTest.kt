package me.parham1995.passwords.passkey

import com.google.common.truth.Truth.assertThat
import org.junit.Assert.assertThrows
import org.junit.Test

class RpIdsTest {
    @Test
    fun `a page may use its own domain or a parent that is a site`() {
        assertThat(RpIds.resolve("https://login.example.com", null)).isEqualTo("login.example.com")
        assertThat(RpIds.resolve("https://login.example.com", "example.com")).isEqualTo("example.com")
        assertThat(RpIds.resolve("https://login.example.com:8443/", "login.example.com")).isEqualTo("login.example.com")
        assertThat(RpIds.resolve("https://a.b.example.co.uk", "example.co.uk")).isEqualTo("example.co.uk")
        assertThat(RpIds.resolve("http://localhost:3000", null)).isEqualTo("localhost")
    }

    @Test
    fun `a page may not use another site, a public suffix or an insecure origin`() {
        listOf(
            "https://example.com" to "other.com",
            "https://evil-example.com" to "example.com",
            "https://example.com" to "com",
            "https://a.example.co.uk" to "co.uk",
            "https://example.com" to "Example.com",
            "http://example.com" to null,
            "https://user@example.com" to null,
            "https://example.com/path" to null,
            "https://192.168.1.1" to null,
            "android:apk-key-hash:abc" to null,
        ).forEach { (origin, rpId) ->
            assertThrows("$origin $rpId", PasskeyException::class.java) { RpIds.resolve(origin, rpId) }
        }
    }

    @Test
    fun `domains are stored in ASCII and lower case`() {
        assertThat(RpIds.canonical("Example.COM")).isEqualTo("example.com")
        assertThat(RpIds.canonical("bücher.example")).isEqualTo("xn--bcher-kva.example")
        assertThat(RpIds.canonical("a..b")).isNull()
        assertThat(RpIds.canonical("10.0.0.1")).isNull()
    }

    @Test
    fun `an app's origin is the hash of its certificate`() {
        assertThat(
            RpIds.apkOrigin(byteArrayOf()),
        ).isEqualTo("android:apk-key-hash:47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU")
    }
}
