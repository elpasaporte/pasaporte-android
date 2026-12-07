package me.parham1995.passwords.store

import com.google.common.truth.Truth.assertThat
import org.junit.Test
import java.io.File

class PasskeyNamesTest {
    private fun item(name: String) = PasswordStore.Item(name, File("$name.gpg"))

    @Test
    fun `passkeys are found below every folder named passkeys`() {
        assertThat(PasskeyNames.rpIdOf("passkeys/example.com/alice")).isEqualTo("example.com")
        assertThat(PasskeyNames.rpIdOf("team/passkeys/Example.com/alice")).isEqualTo("example.com")
        assertThat(PasskeyNames.rpIdOf("Passkeys/example.com/alice")).isEqualTo("example.com")
        assertThat(PasskeyNames.rpIdOf("websites/example.com/alice")).isNull()
        assertThat(PasskeyNames.rpIdOf("passkeys/example.com")).isNull()
        assertThat(PasskeyNames.rpIdOf("passkeys/example.com/alice/extra")).isNull()
    }

    @Test
    fun `own passkeys come before shared ones`() {
        val items =
            listOf(
                item("team/passkeys/example.com/alice"),
                item("passkeys/example.com/bob"),
                item("passkeys/other.com/alice"),
                item("example.com/alice"),
            )
        assertThat(PasskeyNames.namesFor(items, "Example.com").map { it.name })
            .containsExactly("passkeys/example.com/bob", "team/passkeys/example.com/alice")
            .inOrder()
    }

    @Test
    fun `account names are safe file names, as gopass makes them`() {
        assertThat(PasskeyNames.sanitize("alice@example.com")).isEqualTo("alice@example.com")
        assertThat(PasskeyNames.sanitize("a/b\\c<d>e:f\"g|h?i*j")).isEqualTo("a_b_c_d_e_f_g_h_i_j")
        assertThat(PasskeyNames.sanitize("..hidden.. ")).isEqualTo("hidden")
        assertThat(PasskeyNames.sanitize("tab\there nbsp")).isEqualTo("tabherenbsp")
        assertThat(PasskeyNames.sanitize("con.txt")).isEqualTo("_con.txt")
        assertThat(PasskeyNames.sanitize("é".repeat(60)).toByteArray().size).isEqualTo(100)
        assertThat(PasskeyNames.sanitize(" . ")).isEmpty()
    }

    @Test
    fun `password autofill does not offer passkey entries`() {
        val items = listOf(item("passkeys/github.com/alice"), item("websites/github.com/alice"))
        val matches = CredentialMatcher.find(items, CredentialMatcher.Target.Web("github.com"))
        assertThat(matches.map { it.item.name }).containsExactly("websites/github.com/alice")
    }

    @Test
    fun `a passkey line is a secret field`() {
        val entry = PassEntry.parse("\npasskey: {\"v\":1}\n")
        assertThat(entry.fields.single().isSecret).isTrue()
        assertThat(entry.format()).isEqualTo("\npasskey: {\"v\":1}\n")
    }
}
