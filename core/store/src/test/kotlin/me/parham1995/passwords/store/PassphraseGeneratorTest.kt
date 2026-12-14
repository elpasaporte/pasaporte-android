package me.parham1995.passwords.store

import com.google.common.truth.Truth.assertThat
import org.junit.Test
import java.security.MessageDigest
import java.security.SecureRandom

class PassphraseGeneratorTest {
    private val file: ByteArray =
        PassphraseGenerator::class.java.getResourceAsStream(PassphraseGenerator.WORDLIST)!!.use { it.readBytes() }

    @Test
    fun `the word list is the EFF's file, byte for byte`() {
        val digest = MessageDigest.getInstance("SHA-256").digest(file).joinToString("") { "%02x".format(it) }
        assertThat(digest).isEqualTo(EFF_LARGE_SHA256)
    }

    @Test
    fun `the list has 7776 distinct words, one for each roll of five dice`() {
        val lines = String(file, Charsets.US_ASCII).lines().filter { it.isNotEmpty() }
        val rolls =
            (0 until 7776).map { n ->
                (4 downTo 0).joinToString("") { place -> ((n / pow6(place)) % 6 + 1).toString() }
            }
        assertThat(lines.map { it.substringBefore('\t') }).containsExactlyElementsIn(rolls).inOrder()
        assertThat(PassphraseGenerator.words).hasSize(7776)
        assertThat(PassphraseGenerator.words.toSet()).hasSize(7776)
    }

    @Test
    fun `six words from the list, joined by a hyphen`() {
        // The list itself has hyphenated words (drop-down, t-shirt), so the
        // phrase is rebuilt from the same draws rather than split.
        val expected = seeded().let { r -> List(6) { PassphraseGenerator.words[r.nextInt(7776)] } }
        assertThat(PassphraseGenerator.generate(random = seeded())).isEqualTo(expected.joinToString("-"))
    }

    @Test
    fun `every word comes from the list`() {
        val words = PassphraseGenerator.words.toSet()
        repeat(200) {
            val parts = PassphraseGenerator.generate(PassphraseGenerator.Options(separator = " ")).split(" ")
            assertThat(parts).hasSize(6)
            parts.forEach { assertThat(words).contains(it) }
        }
    }

    @Test
    fun `the word count and separator are honoured`() {
        val phrase = PassphraseGenerator.generate(PassphraseGenerator.Options(words = 9, separator = " "))
        assertThat(phrase.split(" ")).hasSize(9)
    }

    @Test
    fun `the draw comes from the random source it is given`() {
        val a = PassphraseGenerator.generate(random = seeded())
        val b = PassphraseGenerator.generate(random = seeded())
        assertThat(a).isEqualTo(b)
    }

    @Test
    fun `each word is worth log2 of 7776 bits`() {
        assertThat(PassphraseGenerator.entropyBits(1)).isWithin(1e-9).of(12.92481250360578)
        assertThat(PassphraseGenerator.entropyBits(6)).isWithin(1e-9).of(77.54887502163468)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `no words is refused`() {
        PassphraseGenerator.generate(PassphraseGenerator.Options(words = 0))
    }

    private fun pow6(n: Int): Int = (1..n).fold(1) { acc, _ -> acc * 6 }

    /** SHA1PRNG with a seed set before first use is deterministic; the default algorithm is not. */
    private fun seeded(): SecureRandom = SecureRandom.getInstance("SHA1PRNG").apply { setSeed(42L) }

    private companion object {
        /** The EFF large word list as eff.org serves it, and as goxkcdpwgen embeds it for gopass's `--xkcd`. */
        const val EFF_LARGE_SHA256 = "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
    }
}
