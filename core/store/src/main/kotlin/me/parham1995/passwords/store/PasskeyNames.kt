package me.parham1995.passwords.store

/**
 * Where gopass keeps passkeys, read from entry names alone.
 *
 * gopass 1.17.6 stores the passkeys of one account in an entry named
 * `passkeys/<rp-id>/<account>`, one `passkey: <json>` line per passkey. It also
 * finds them in any other folder named `passkeys`, such as
 * `team/passkeys/<rp-id>/<account>` in a shared store, but writes new ones
 * only below its `passkey.prefix`, which is `passkeys` unless the desktop's
 * own config says otherwise.
 *
 * The name is only an index: which site a passkey belongs to is decided by
 * the `rpId` inside the encrypted line.
 */
object PasskeyNames {
    /** The folder new passkeys are written to, gopass's default `passkey.prefix`. */
    const val PREFIX = "passkeys"

    /** The key of the lines that hold a passkey. */
    const val KEY = "passkey"

    /** The RP ID the name files its entry under, or null when it is not a passkey entry. */
    fun rpIdOf(name: String): String? {
        val parts = name.split('/')
        if (parts.size < 3) return null
        val (folder, rpId, account) = parts.takeLast(3)
        if (rpId.isEmpty() || account.isEmpty() || !folder.equals(PREFIX, ignoreCase = true)) return null
        return rpId.lowercase()
    }

    fun isPasskeyName(name: String): Boolean = rpIdOf(name) != null

    /** Whether [name] is in the folder new passkeys are written to, rather than a shared one. */
    fun isOwn(name: String): Boolean = name.startsWith("$PREFIX/") && rpIdOf(name) != null

    /**
     * The entries that may hold passkeys for [rpId], own ones first, as gopass
     * orders them. Nothing is decrypted.
     */
    fun namesFor(
        items: List<PasswordStore.Item>,
        rpId: String,
    ): List<PasswordStore.Item> =
        items
            .filter { rpIdOf(it.name) == rpId.lowercase() }
            .sortedWith(compareBy<PasswordStore.Item> { !isOwn(it.name) }.thenBy { it.name })

    /** The entry a new passkey for [account] at [rpId] goes to. */
    fun secretName(
        rpId: String,
        account: String,
    ): String = "$PREFIX/$rpId/$account"

    /**
     * gopass's `sanitizeName`: an account name that is safe as one element of
     * an entry name on every platform, or an empty string when nothing usable
     * is left.
     */
    fun sanitize(value: String): String {
        val mapped = StringBuilder()
        var i = 0
        while (i < value.length) {
            val cp = value.codePointAt(i)
            i += Character.charCount(cp)
            when {
                // Separators, and the characters Windows reserves in file names.
                cp < 0x80 && cp.toChar() in "/\\<>:\"|?*" -> mapped.append('_')
                // Go's unicode.IsPrint: no control characters, and no space but ' '.
                !isPrintable(cp) -> Unit
                else -> mapped.appendCodePoint(cp)
            }
        }
        var result = truncateUtf8(mapped.toString(), MAX_NAME_BYTES)
        result = result.trimStart('.', ' ').trimEnd('.', ' ')
        val device =
            result
                .uppercase()
                .substringBefore('.')
                .trimEnd(' ')
        if (device in WINDOWS_DEVICES) result = "_$result"
        return result
    }

    private fun isPrintable(cp: Int): Boolean =
        when (Character.getType(cp).toByte()) {
            Character.UNASSIGNED,
            Character.CONTROL,
            Character.FORMAT,
            Character.PRIVATE_USE,
            Character.SURROGATE,
            Character.LINE_SEPARATOR,
            Character.PARAGRAPH_SEPARATOR,
            -> false
            Character.SPACE_SEPARATOR -> cp == ' '.code
            else -> true
        }

    /** The longest prefix of [value] that fits in [max] bytes of UTF-8, never splitting a character. */
    private fun truncateUtf8(
        value: String,
        max: Int,
    ): String {
        if (value.toByteArray(Charsets.UTF_8).size <= max) return value
        val out = StringBuilder()
        var bytes = 0
        var i = 0
        while (i < value.length) {
            val cp = value.codePointAt(i)
            val size = String(Character.toChars(cp)).toByteArray(Charsets.UTF_8).size
            if (bytes + size > max) break
            out.appendCodePoint(cp)
            bytes += size
            i += Character.charCount(cp)
        }
        return out.toString()
    }

    private const val MAX_NAME_BYTES = 100

    private val WINDOWS_DEVICES =
        setOf("CON", "PRN", "AUX", "NUL") + (1..9).flatMap { listOf("COM$it", "LPT$it") }
}
