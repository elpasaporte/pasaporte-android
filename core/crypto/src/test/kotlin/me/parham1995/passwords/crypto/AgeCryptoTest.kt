package me.parham1995.passwords.crypto

import com.google.common.truth.Truth.assertThat
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * The fixtures in `resources/age/` were made by the age 1.4 CLI with
 * throwaway keys (`age-keygen`, `age -r`), so these tests prove the phone
 * reads what age and gopass write. The keys protect nothing else.
 */
class AgeCryptoTest {
    private fun resource(name: String): ByteArray =
        checkNotNull(javaClass.getResourceAsStream("/age/$name")) { name }.use { it.readBytes() }

    /** The `AGE-SECRET-KEY-…` line of an age-keygen file. */
    private fun identity(name: String): CharArray =
        String(resource(name)).lineSequence().first { it.startsWith("AGE-SECRET-KEY-") }.toCharArray()

    private fun recipient(name: String): String = String(resource(name)).trim()

    private val plain get() = resource("plain.txt")

    @Test
    fun `reads an X25519 entry that the age CLI wrote`() {
        assertThat(AgeCrypto.decrypt(resource("x25519-only.age"), identity("x25519.key"))).isEqualTo(plain)
    }

    @Test
    fun `reads a post-quantum entry that the age CLI wrote`() {
        assertThat(AgeCrypto.decrypt(resource("pq-only.age"), identity("pq.key"))).isEqualTo(plain)
    }

    @Test
    fun `an identity's recipient is the one age-keygen prints`() {
        assertThat(AgeCrypto.recipientOf(identity("x25519.key"))).isEqualTo(recipient("x25519.recipient"))
        assertThat(AgeCrypto.recipientOf(identity("pq.key"))).isEqualTo(recipient("pq.recipient"))
    }

    @Test
    fun `an entry for someone else says so`() {
        assertThrows(NotForThisIdentity::class.java) {
            AgeCrypto.decrypt(resource("x25519-only.age"), AgeCrypto.newIdentity(postQuantum = false).identity)
        }
    }

    @Test
    fun `what the phone writes opens for every recipient`() {
        for (postQuantum in listOf(false, true)) {
            val a = AgeCrypto.newIdentity(postQuantum)
            val b = AgeCrypto.newIdentity(postQuantum)
            val sealed = AgeCrypto.encrypt(plain, listOf(a.recipient, b.recipient))
            assertThat(String(sealed.copyOf(HEADER.length))).isEqualTo(HEADER)
            assertThat(AgeCrypto.decrypt(sealed, a.identity)).isEqualTo(plain)
            assertThat(AgeCrypto.decrypt(sealed, b.identity)).isEqualTo(plain)
            assertThat(AgeCrypto.isPostQuantum(a.recipient)).isEqualTo(postQuantum)
        }
    }

    @Test
    fun `a recipient the phone cannot encrypt for is refused, never skipped`() {
        val hardware = "age1tag1qt6f0ardeeqxfuxjkuqnh8waek6m6flfupey2yf9maptu8l8rtaay3ssnkz"
        assertThat(AgeCrypto.canEncryptFor(hardware)).isFalse()
        assertThrows(UnsupportedRecipient::class.java) {
            AgeCrypto.encrypt(plain, listOf(recipient("x25519.recipient"), hardware))
        }
        assertThrows(UnsupportedRecipient::class.java) {
            AgeCrypto.encrypt(plain, listOf("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"))
        }
    }

    @Test
    fun `post-quantum and classic recipients are not mixed, as age refuses`() {
        assertThrows(MixedRecipients::class.java) {
            AgeCrypto.encrypt(plain, listOf(recipient("x25519.recipient"), recipient("pq.recipient")))
        }
    }

    private companion object {
        const val HEADER = "age-encryption.org/v1\n"
    }
}
