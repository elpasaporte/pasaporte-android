package me.parham1995.passwords.passkey

import me.parham1995.passwords.store.CredentialMatcher
import java.net.IDN
import java.security.MessageDigest

/**
 * The relying party a request is for, and whether the asking page may use it.
 *
 * WebAuthn lets a page on `https://login.example.com` use passkeys of
 * `example.com` or `login.example.com`, never of another site and never of a
 * public suffix such as `co.uk`. The browser checks this before it asks a
 * provider, against the full public-suffix list; this repeats the check with
 * the short list [CredentialMatcher.registrable] knows, so that a browser that
 * did not check still cannot get a passkey of an unrelated site.
 */
object RpIds {
    private const val MAX_DOMAIN = 253
    private const val MAX_LABEL = 63
    private const val APK_KEY_HASH = "android:apk-key-hash:"

    /** [host] as gopass stores an RP ID -- ASCII, lower case -- or null when it is not a domain. */
    fun canonical(host: String): String? {
        if (host.isEmpty()) return null
        val ascii =
            try {
                IDN.toASCII(host, IDN.ALLOW_UNASSIGNED).lowercase()
            } catch (e: IllegalArgumentException) {
                return null
            }
        if (ascii.length > MAX_DOMAIN) return null
        val labels = ascii.split('.')
        if (labels.any { label -> label.isEmpty() || label.length > MAX_LABEL || !label.all(::isLabelChar) }) {
            return null
        }
        if (isNumeric(labels.last())) return null
        return ascii
    }

    /**
     * The RP ID a page at [origin] asks for: [requested] when the page may use
     * it, else the origin's own host when nothing was requested.
     */
    fun resolve(
        origin: String,
        requested: String?,
    ): String {
        val host = hostOf(origin)
        if (requested == null) return host
        val rpId = canonical(requested) ?: throw PasskeyException("invalid RP ID \"$requested\"")
        if (rpId != requested) throw PasskeyException("RP ID \"$requested\" is not in its canonical form \"$rpId\"")
        if (rpId == host) return rpId
        if (!host.endsWith(".$rpId")) throw PasskeyException("RP ID \"$rpId\" is not a domain of $host")
        // A parent domain must still be a site of its own, not a public suffix.
        val registrable = CredentialMatcher.registrable(host)
        if (rpId != registrable && !rpId.endsWith(".$registrable")) {
            throw PasskeyException("RP ID \"$rpId\" is a public suffix")
        }
        return rpId
    }

    /**
     * The domain of a web origin: `https://example.com`, or plain HTTP on
     * `localhost` only. Anything else -- a path, a user, another scheme -- is
     * not an origin WebAuthn accepts.
     */
    fun hostOf(origin: String): String {
        val trimmed = origin.removeSuffix("/")
        val scheme = trimmed.substringBefore("://", "").lowercase()
        val rest = trimmed.substringAfter("://", "")
        if (scheme !in setOf("https", "http") || rest.isEmpty() || rest.any { it in "/?#\\@% " || it.code < 0x20 }) {
            throw PasskeyException("not a web origin: $origin")
        }
        val host = canonical(rest.substringBefore(':')) ?: throw PasskeyException("not a domain: $origin")
        if (scheme == "http" && host != "localhost" && !host.endsWith(".localhost")) {
            throw PasskeyException("not a secure origin: $origin")
        }
        return host
    }

    /**
     * The origin Android gives a native app in its client data: the SHA-256
     * of its signing certificate. A relying party lists the apps it trusts by
     * this value, so an app cannot pass itself off as another site's app.
     */
    fun apkOrigin(signingCertificate: ByteArray): String =
        APK_KEY_HASH + Base64Url.encode(MessageDigest.getInstance("SHA-256").digest(signingCertificate))

    private fun isLabelChar(c: Char) = c in 'a'..'z' || c in '0'..'9' || c == '-' || c == '_'

    private fun isNumeric(label: String): Boolean {
        val hex = label.startsWith("0x")
        val digits = if (hex) label.drop(2) else label
        return digits.all { if (hex) it.isDigit() || it in 'a'..'f' else it.isDigit() }
    }
}
