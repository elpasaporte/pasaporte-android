package me.parham1995.passwords.passkey

import com.google.common.truth.Truth.assertThat
import org.junit.Assert.assertThrows
import org.junit.Test

class PasskeyLinesTest {
    private fun passkey(user: String = "alice") =
        Passkey.create("example.com", "handle".toByteArray(), user, "", CoseAlgorithm.EdDSA)

    @Test
    fun `a new entry is what gopass writes, an empty password line and then the passkey`() {
        val p = passkey()
        assertThat(PasskeyLines.append("", p)).isEqualTo("\npasskey: ${p.encode()}\n")
    }

    @Test
    fun `adding to an entry keeps every line it had`() {
        val text = "hunter2\nlogin: alice\nnotes without a newline"
        val p = passkey()
        val added = PasskeyLines.append(text, p)
        assertThat(added).isEqualTo("$text\npasskey: ${p.encode()}\n")
        val read = PasskeyLines.read(added)
        assertThat(read.lines.map { it.index }).containsExactly(3)
        assertThat(read.errors).isEmpty()
    }

    @Test
    fun `the password line is never a passkey, and broken lines are reported`() {
        val text = "passkey: {}\npasskey: nonsense\npasskey: ${passkey().encode()}\n"
        val read = PasskeyLines.read(text)
        assertThat(read.lines.map { it.index }).containsExactly(2)
        assertThat(read.errors).hasSize(1)
        assertThat(read.errors.single()).startsWith("line 2:")
    }

    @Test
    fun `replacing a line touches only that line`() {
        val a = passkey("a")
        val b = passkey("b")
        val text = PasskeyLines.append(PasskeyLines.append("pw\nurl: x", a), a)
        val replaced = PasskeyLines.replace(text, 3, b)
        assertThat(replaced).isEqualTo("pw\nurl: x\npasskey: ${a.encode()}\npasskey: ${b.encode()}\n")
        assertThrows(IllegalArgumentException::class.java) { PasskeyLines.replace(text, 1, b) }
    }

    @Test
    fun `a YAML entry gets no passkey`() {
        assertThrows(PasskeyException::class.java) { PasskeyLines.append("pw\n---\nuser: alice\n", passkey()) }
    }
}
