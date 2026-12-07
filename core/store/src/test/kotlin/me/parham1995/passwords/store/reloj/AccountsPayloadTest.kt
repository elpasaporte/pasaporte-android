package me.parham1995.passwords.store.reloj

import com.google.common.truth.Truth.assertThat
import me.parham1995.passwords.store.PassEntry
import org.junit.Assert.assertThrows
import org.junit.Test

/**
 * The vectors of reloj's own `AccountsPayloadTest`, unchanged, so a change on
 * either side that would break the other fails here; then what the phone adds:
 * which entries make an account.
 */
class AccountsPayloadTest {
    private val accounts =
        listOf(
            Account("example.org/alice", "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP"),
            Account("example.net/bob", "otpauth://totp/bob?secret=KRSXG5A&digits=8&algorithm=SHA256"),
        )

    private fun decode(json: String) = AccountsPayload.decode(json.toByteArray())

    private fun entry(otp: String?) = PassEntry(password = "hunter2", fields = emptyList(), otpUri = otp, notes = "")

    @Test
    fun `round-trips a list in its order`() {
        assertThat(
            AccountsPayload.decode(AccountsPayload.encode(accounts)),
        ).containsExactlyElementsIn(accounts).inOrder()
    }

    @Test
    fun `writes the documented shape`() {
        val json = AccountsPayload.encode(accounts.take(1)).toString(Charsets.UTF_8)
        assertThat(json).isEqualTo(
            """{"v":1,"accounts":[{"name":"example.org/alice","uri":"otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP"}]}""",
        )
    }

    @Test
    fun `an empty list clears the watch`() {
        assertThat(decode("""{"v":1,"accounts":[]}""")).isEmpty()
        assertThat(AccountsPayload.encode(emptyList()).toString(Charsets.UTF_8)).isEqualTo("""{"v":1,"accounts":[]}""")
    }

    @Test
    fun `ignores members it does not know`() {
        val decoded =
            decode(
                """{"v":1,"sent":"later","accounts":[{"name":"a","uri":"otpauth://totp/a?secret=JBSWY3DP","icon":"x"}]}""",
            )
        assertThat(decoded.single().name).isEqualTo("a")
    }

    @Test
    fun `refuses another version, a bad URI or a blank name, whole`() {
        assertThrows(IllegalArgumentException::class.java) { decode("""{"v":2,"accounts":[]}""") }
        assertThrows(IllegalArgumentException::class.java) {
            decode(
                """{"v":1,"accounts":[{"name":"a","uri":"otpauth://totp/a?secret=JBSWY3DP"},{"name":"b","uri":"otpauth://hotp/b?secret=JBSWY3DP"}]}""",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            decode("""{"v":1,"accounts":[{"name":" ","uri":"otpauth://totp/a?secret=JBSWY3DP"}]}""")
        }
        assertThrows(IllegalArgumentException::class.java) { decode("not json") }
    }

    @Test
    fun `never prints a secret`() {
        assertThat(accounts.first().toString()).doesNotContain("JBSWY3DP")
    }

    @Test
    fun `an entry with a TOTP URI makes an account named after the entry`() {
        val account = Account.of("example.org/alice", entry(" otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP\n"))
        assertThat(account).isEqualTo(accounts.first())
        assertThat(account!!.uri).doesNotContain("hunter2")
    }

    @Test
    fun `leaves out what the watch would refuse`() {
        assertThat(Account.of("a", entry(null))).isNull()
        assertThat(Account.of("a", entry("otpauth://hotp/a?secret=JBSWY3DP&counter=1"))).isNull()
        assertThat(Account.of(" ", entry("otpauth://totp/a?secret=JBSWY3DP"))).isNull()
        // The phone's own parser defaults these; the watch refuses them.
        assertThat(Account.of("a", entry("otpauth://totp/a?secret=JBSWY3DP&algorithm=MD5"))).isNull()
        assertThat(Account.of("a", entry("otpauth://totp/a?secret=JBSWY3DP&period=0"))).isNull()
        assertThat(Account.of("a", entry("otpauth://totp/a?secret="))).isNull()
        assertThat(Account.of("a", entry("otpauth://totp/a?secret=%3D%3D"))).isNull()
    }

    @Test
    fun `every account it makes is one the watch takes`() {
        val made =
            listOf(
                "otpauth://totp/a?secret=JBSWY3DP&algorithm=sha512&period=60&digits=9",
                "otpauth://totp/Issuer:b?secret=jbsw%20y3dp&issuer=Issuer",
            ).mapIndexed { i, uri -> Account.of("n$i", entry(uri)) }
        assertThat(made).doesNotContain(null)
        assertThat(AccountsPayload.decode(AccountsPayload.encode(made.filterNotNull()))).hasSize(2)
    }
}
