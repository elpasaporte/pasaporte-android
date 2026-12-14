package me.parham1995.passwords.store

import java.security.SecureRandom
import kotlin.math.log2

/**
 * Diceware passphrases from the EFF large word list: each word is one of
 * 7,776 (five dice), so it adds log2(7776) ≈ 12.9 bits. The list is the
 * same file gopass's `--xkcd` generator uses, pinned by its SHA-256 in the
 * test, so a passphrase made here and one made by `gopass pwgen --xkcd`
 * come from the same words.
 */
object PassphraseGenerator {
    data class Options(
        /** Six words are about 77 bits, the strength the EFF and diceware.rempe.us recommend. */
        val words: Int = 6,
        val separator: String = "-",
    )

    /** The list's path on the class path; absolute, so R8 moving this class cannot break it. */
    const val WORDLIST = "/me/parham1995/passwords/store/eff_large_wordlist.txt"

    /** The words in dice order; each line of the file is `<five dice>\t<word>`. */
    val words: List<String> by lazy {
        val stream =
            requireNotNull(PassphraseGenerator::class.java.getResourceAsStream(WORDLIST)) { "$WORDLIST is missing" }
        stream.bufferedReader().useLines { lines ->
            lines.filter { it.isNotBlank() }.map { it.substringAfter('\t') }.toList()
        }
    }

    fun generate(
        options: Options = Options(),
        random: SecureRandom = SecureRandom(),
    ): String {
        require(options.words > 0) { "a passphrase needs at least one word" }
        val list = words
        // nextInt(bound) rejects the draws that would bias the result, unlike `nextInt() % bound`.
        return List(options.words) { list[random.nextInt(list.size)] }.joinToString(options.separator)
    }

    /** The strength of [count] words drawn uniformly from the list, in bits. */
    fun entropyBits(count: Int): Double = count * log2(words.size.toDouble())
}
