package me.parham1995.passwords.store.reloj

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import me.parham1995.passwords.store.PassEntry
import me.parham1995.passwords.store.Totp
import java.net.URI
import java.net.URLDecoder

/**
 * The names the phone and reloj, the Wear OS app, agree on in the Wearable
 * Data Layer. They are a copy of reloj's `Protocol`, and its README's
 * "Protocol" section is the contract; change both repositories together.
 */
object Protocol {
    /** Phone to watch: an [AccountsPayload] that replaces every account on the watch. */
    const val ACCOUNTS_PATH = "/reloj/v1/accounts"

    /** Watch to phone, empty: asks the phone to send its picked accounts again. */
    const val REQUEST_PATH = "/reloj/v1/request"

    /** Advertised by the watch app, so the phone finds the nodes to send to. */
    const val WATCH_CAPABILITY = "reloj_watch"

    /** Advertised by this app (`res/values/wear.xml`), so the watch finds the node to ask. */
    const val PHONE_CAPABILITY = "reloj_phone"

    const val VERSION = 1
}

/** One account picked for the watch: the name to show and its `otpauth://totp/` URI. */
@Serializable
data class Account(
    val name: String,
    val uri: String,
) {
    override fun toString(): String = "Account($name)"

    companion object {
        /**
         * The account for entry [name], or null when the entry has no TOTP URI
         * the watch can use. The watch refuses a whole list for one bad URI,
         * so a bad one is left out here rather than sent.
         */
        fun of(
            name: String,
            entry: PassEntry,
        ): Account? {
            val uri = entry.otpUri?.trim() ?: return null
            return if (name.isNotBlank() && watchAccepts(uri)) Account(name, uri) else null
        }

        /**
         * reloj's parser is stricter than [Totp.parse] in three ways: an unknown
         * algorithm, a period of zero or less and an empty secret are refused
         * rather than defaulted.
         */
        internal fun watchAccepts(uri: String): Boolean {
            if (Totp.parse(uri) == null) return false
            val query =
                URI(uri.trim().replace(" ", "%20"))
                    .rawQuery
                    .orEmpty()
                    .split('&')
                    .filter { '=' in it }
                    .associate { part ->
                        val (key, value) = part.split('=', limit = 2)
                        key.lowercase() to URLDecoder.decode(value, Charsets.UTF_8)
                    }
            val algorithm = query["algorithm"]?.uppercase()
            val period = query["period"]?.toLongOrNull()
            return (algorithm == null || algorithm in ALGORITHMS) &&
                (query["period"] == null || (period != null && period > 0)) &&
                query["secret"].orEmpty().any { it !in BASE32_FILLER }
        }

        private val ALGORITHMS = setOf("SHA1", "SHA256", "SHA512")

        /** What base32 decoding skips, on both sides: a secret of only these is empty. */
        private const val BASE32_FILLER = " -="
    }
}

/** The body of [Protocol.ACCOUNTS_PATH], as UTF-8 JSON; byte for byte reloj's `AccountsPayload`. */
@Serializable
data class AccountsPayload(
    val v: Int,
    val accounts: List<Account>,
) {
    companion object {
        private val json = Json { ignoreUnknownKeys = true }

        fun encode(accounts: List<Account>): ByteArray =
            json.encodeToString(serializer(), AccountsPayload(Protocol.VERSION, accounts)).toByteArray(Charsets.UTF_8)

        /**
         * The accounts in [bytes], read the way the watch reads them, so the
         * tests check what the watch will make of what [encode] wrote. Throws
         * [IllegalArgumentException] for another version or for any account the
         * watch would refuse: a list is taken whole or not at all.
         */
        fun decode(bytes: ByteArray): List<Account> {
            val payload = json.decodeFromString(serializer(), bytes.toString(Charsets.UTF_8))
            require(payload.v == Protocol.VERSION) { "unsupported version ${payload.v}" }
            payload.accounts.forEach { account ->
                require(account.name.isNotBlank()) { "an account has no name" }
                require(Account.watchAccepts(account.uri)) { "not a TOTP URI: ${account.name}" }
            }
            return payload.accounts
        }
    }
}
