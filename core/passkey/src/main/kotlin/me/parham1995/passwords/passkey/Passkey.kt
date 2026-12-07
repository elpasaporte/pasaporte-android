package me.parham1995.passwords.passkey

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import me.parham1995.passwords.store.PassEntry
import me.parham1995.passwords.store.PasskeyNames
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Instant
import java.time.format.DateTimeParseException
import java.time.temporal.ChronoUnit

/**
 * One passkey: one `passkey: <json>` line of a gopass entry (schema version 1
 * of gopass 1.17.6's `credentialJSON`).
 *
 * A passkey read from a line keeps that line's JSON object, members this
 * version does not know included, so that writing it back -- only ever to
 * move its signature counter -- changes nothing else.
 */
class Passkey private constructor(
    val id: ByteArray,
    val rpId: String,
    val userHandle: ByteArray,
    val userName: String,
    val userDisplayName: String,
    val key: PasskeyKey,
    /** Zero for a synced passkey; greater than zero opts it in to counting. */
    val signCount: Long,
    val backupEligible: Boolean,
    val backupState: Boolean,
    val created: Instant?,
    private val json: JsonObject,
) {
    val counting: Boolean get() = signCount > 0

    /** The line's JSON, compact and on one line. */
    fun encode(): String = json.toString()

    /** The same passkey with its counter one higher, as gopass's `Advance`. */
    fun advanced(): Passkey {
        if (!counting) return this
        if (signCount >= MAX_SIGN_COUNT) throw PasskeyException("signature counter is exhausted")
        val next = signCount + 1
        return Passkey(
            id,
            rpId,
            userHandle,
            userName,
            userDisplayName,
            key,
            next,
            backupEligible,
            backupState,
            created,
            JsonObject(json + (SIGN_COUNT to JsonPrimitive(next))),
        )
    }

    /** `alice (Alice)`, as gopass labels an account. */
    val label: String
        get() =
            when {
                userName.isNotBlank() && userDisplayName.isNotBlank() && userName != userDisplayName ->
                    "$userName ($userDisplayName)"
                userName.isNotBlank() -> userName
                userDisplayName.isNotBlank() -> userDisplayName
                else -> Base64Url.encode(id)
            }

    /** The entry name gopass would choose for this passkey's account. */
    val accountName: String
        get() =
            listOf(userName, userDisplayName).map(PasskeyNames::sanitize).firstOrNull { it.isNotEmpty() }
                ?: if (id.size > NEW_ID_BYTES) {
                    Base64Url.encode(MessageDigest.getInstance("SHA-256").digest(id))
                } else {
                    Base64Url.encode(id)
                }

    override fun toString(): String = "Passkey($label at $rpId, ${Base64Url.encode(id)})"

    companion object {
        private const val SCHEMA_VERSION = 1
        private const val NEW_ID_BYTES = 32
        private const val MAX_ID_BYTES = 1023
        private const val MAX_USER_HANDLE_BYTES = 64
        private const val MAX_SIGN_COUNT = 0xffffffffL
        private const val SIGN_COUNT = "signCount"

        /** A new passkey for an account, with a fresh key and a random 32-byte ID. */
        fun create(
            rpId: String,
            userHandle: ByteArray,
            userName: String,
            userDisplayName: String,
            algorithm: CoseAlgorithm,
            random: SecureRandom = SecureRandom(),
            now: Instant = Instant.now(),
        ): Passkey {
            val id = ByteArray(NEW_ID_BYTES).also(random::nextBytes)
            val key = PasskeyKey.generate(algorithm, random)
            val created = now.truncatedTo(ChronoUnit.SECONDS)
            // gopass's member order, so a line made here reads like one made there.
            val json =
                JsonObject(
                    linkedMapOf(
                        "v" to JsonPrimitive(SCHEMA_VERSION),
                        "rpId" to JsonPrimitive(rpId),
                        "userName" to JsonPrimitive(userName),
                        "userDisplayName" to JsonPrimitive(userDisplayName),
                        "userHandle" to JsonPrimitive(Base64Url.encode(userHandle)),
                        "credentialId" to JsonPrimitive(Base64Url.encode(id)),
                        "key" to JsonPrimitive(Base64Url.encode(key.pkcs8())),
                        SIGN_COUNT to JsonPrimitive(0),
                        "coseAlg" to JsonPrimitive(algorithm.id),
                        "backupEligible" to JsonPrimitive(true),
                        "backupState" to JsonPrimitive(true),
                        "creationDate" to JsonPrimitive(created.toString()),
                    ),
                )
            return Passkey(
                id,
                rpId,
                userHandle.copyOf(),
                userName,
                userDisplayName,
                key,
                0,
                true,
                true,
                created,
                json,
            ).also { it.validate() }
        }

        /** Reads one line's JSON; throws [PasskeyException] when gopass would refuse it too. */
        fun decode(line: String): Passkey =
            try {
                decodeObject(Json.parseToJsonElement(line.trim()) as? JsonObject)
            } catch (e: IllegalArgumentException) {
                // Not JSON, or a member of the wrong JSON type.
                throw PasskeyException("invalid passkey: ${e.message}", e)
            }

        private fun decodeObject(found: JsonObject?): Passkey {
            val json = found ?: throw PasskeyException("invalid passkey: not a JSON object")

            // Go's decoder matches member names in any case.
            fun member(name: String): JsonElement? =
                json[name] ?: json.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value

            fun string(name: String): String? =
                member(name)?.takeIf { it != JsonNull }?.let {
                    val p = it as? JsonPrimitive ?: throw PasskeyException("invalid passkey: $name")
                    if (!p.isString) throw PasskeyException("invalid passkey: $name is not a string")
                    p.content
                }

            fun bytes(name: String) = string(name)?.let(Base64Url::decode) ?: ByteArray(0)

            fun bool(name: String): Boolean? =
                member(name)?.takeIf { it != JsonNull }?.let {
                    it.jsonPrimitive.booleanOrNull ?: throw PasskeyException("invalid passkey: $name")
                }

            val version = member("v")?.jsonPrimitive?.intOrNull
            if (version != SCHEMA_VERSION) throw PasskeyException("unsupported schema version $version")
            val key = PasskeyKey.parse(bytes("key"))
            val alg = member("coseAlg")?.jsonPrimitive?.intOrNull ?: 0
            if (alg != 0 && alg != key.algorithm.id) {
                throw PasskeyException("algorithm $alg does not match the ${key.algorithm} key")
            }
            val signCount = member(SIGN_COUNT)?.jsonPrimitive?.longOrNull ?: 0
            if (signCount !in 0..MAX_SIGN_COUNT) throw PasskeyException("invalid signature counter")
            val created =
                string("creationDate")?.takeIf { it.isNotEmpty() }?.let {
                    try {
                        Instant.parse(it)
                    } catch (e: DateTimeParseException) {
                        throw PasskeyException("invalid creation date", e)
                    }
                }
            return Passkey(
                id = bytes("credentialId"),
                rpId = string("rpId").orEmpty(),
                userHandle = bytes("userHandle"),
                userName = string("userName").orEmpty(),
                userDisplayName = string("userDisplayName").orEmpty(),
                key = key,
                signCount = signCount,
                backupEligible = bool("backupEligible") ?: true,
                backupState = bool("backupState") ?: true,
                created = created,
                json = json,
            ).also { it.validate() }
        }
    }

    private fun validate() {
        if (id.isEmpty() || id.size > MAX_ID_BYTES) {
            throw PasskeyException("credential ID must have 1 to $MAX_ID_BYTES bytes")
        }
        if (RpIds.canonical(rpId) != rpId) {
            throw PasskeyException("RP ID \"$rpId\" is not a domain in its canonical form")
        }
        if (userHandle.isEmpty() || userHandle.size > MAX_USER_HANDLE_BYTES) {
            throw PasskeyException("user handle must have 1 to $MAX_USER_HANDLE_BYTES bytes")
        }
    }
}

/**
 * The `passkey:` lines of an entry's decrypted text. Lines are read and added
 * as they are; nothing else in the entry is touched, so an entry made by
 * gopass on the desktop keeps its shape.
 */
object PasskeyLines {
    private const val PREFIX = PasskeyNames.KEY + ": "

    /** A passkey and the line it came from. */
    data class Line(
        val index: Int,
        val passkey: Passkey,
    )

    /** What [read] found: the passkeys, and why the lines it skipped could not be read. */
    data class Read(
        val lines: List<Line>,
        val errors: List<String>,
    )

    fun read(text: String): Read {
        val lines = mutableListOf<Line>()
        val errors = mutableListOf<String>()
        // The first line is the password, never a field.
        text.split('\n').forEachIndexed { index, line ->
            if (index == 0 || !line.startsWith(PREFIX)) return@forEachIndexed
            try {
                lines += Line(index, Passkey.decode(line.removePrefix(PREFIX)))
            } catch (e: PasskeyException) {
                errors += "line ${index + 1}: ${e.message}"
            }
        }
        return Read(lines, errors)
    }

    /**
     * [text] with [passkey] added as a last line, the way gopass's `Add` adds
     * one: a new entry gets an empty password line first.
     */
    fun append(
        text: String,
        passkey: Passkey,
    ): String {
        if (text.isNotEmpty() && PassEntry.parse(text).yaml) {
            throw PasskeyException("gopass keeps no passkeys in a YAML entry")
        }
        val base =
            when {
                text.isEmpty() -> "\n"
                text.endsWith('\n') -> text
                else -> text + "\n"
            }
        return base + PREFIX + passkey.encode() + "\n"
    }

    /** [text] with the line at [index] holding [passkey] instead. */
    fun replace(
        text: String,
        index: Int,
        passkey: Passkey,
    ): String {
        val lines = text.split('\n').toMutableList()
        require(index in 1 until lines.size && lines[index].startsWith(PREFIX)) { "line $index holds no passkey" }
        lines[index] = PREFIX + passkey.encode()
        return lines.joinToString("\n")
    }
}
