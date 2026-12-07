package me.parham1995.passwords.passkey

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.io.ByteArrayOutputStream
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * The authenticator side of WebAuthn's two ceremonies, on the JSON that
 * Android's Credential Manager passes: `PublicKeyCredentialCreationOptions`
 * and `PublicKeyCredentialRequestOptions` in, `RegistrationResponseJSON` and
 * `AuthenticationResponseJSON` out. The bytes are the ones gopass's
 * `pkg/passkey` makes: the same AAGUID, flags, `none` attestation and
 * client data.
 */
object WebAuthn {
    /** gopass's AAGUID, so a site sees one authenticator whichever device registered. */
    val AAGUID: ByteArray =
        byteArrayOf(
            0x87.toByte(),
            0x76,
            0x3d,
            0x3e,
            0xd8.toByte(),
            0x5f,
            0x41,
            0xd2.toByte(),
            0x8c.toByte(),
            0x6f,
            0xbd.toByte(),
            0x10,
            0x70,
            0x1e,
            0xcc.toByte(),
            0x95.toByte(),
        )

    private const val PUBLIC_KEY = "public-key"
    private const val REQUIRED = "required"
    private const val FLAG_UP = 0x01
    private const val FLAG_UV = 0x04
    private const val FLAG_BE = 0x08
    private const val FLAG_BS = 0x10
    private const val FLAG_AT = 0x40

    /**
     * Who asks. A browser on Android's privileged list names the page's
     * [origin] and has already built and hashed the client data
     * ([clientDataHash]); any other app is known only by [origin], the hash of
     * its signing certificate, and by [packageName].
     */
    data class Caller(
        val origin: String,
        val packageName: String?,
        val clientDataHash: ByteArray?,
        /** True for a browser whose [origin] is a web page; false for an app. */
        val web: Boolean,
    )

    data class Creation(
        val rpId: String?,
        val rpName: String,
        val userHandle: ByteArray,
        val userName: String,
        val userDisplayName: String,
        val challenge: ByteArray,
        val algorithms: List<Int>,
        val excluded: List<ByteArray>,
        val userVerification: String?,
        val attachment: String?,
        val credProps: Boolean,
    ) {
        val verificationRequired: Boolean get() = userVerification == REQUIRED
    }

    data class Request(
        val rpId: String?,
        val challenge: ByteArray,
        val allowed: List<ByteArray>,
        val userVerification: String?,
    ) {
        val verificationRequired: Boolean get() = userVerification == REQUIRED
    }

    fun parseCreation(json: String): Creation =
        parsing {
            val root = Json.parseToJsonElement(json).jsonObject
            val rp = root["rp"]?.jsonObject ?: throw PasskeyException("rp is missing")
            val user = root["user"]?.jsonObject ?: throw PasskeyException("user is missing")
            val selection = root["authenticatorSelection"] as? JsonObject
            val extensions = root["extensions"] as? JsonObject
            val handle = bytes(user["id"]) ?: throw PasskeyException("user.id is missing")
            if (handle.isEmpty() || handle.size > MAX_USER_HANDLE) {
                throw PasskeyException("user handle must have 1 to $MAX_USER_HANDLE bytes")
            }
            Creation(
                rpId = string(rp["id"]),
                rpName = string(rp["name"]).orEmpty(),
                userHandle = handle,
                userName = string(user["name"]).orEmpty(),
                userDisplayName = string(user["displayName"]).orEmpty(),
                challenge = challenge(root),
                algorithms =
                    (root["pubKeyCredParams"] as? JsonArray)
                        .orEmpty()
                        .map { it.jsonObject }
                        .filter { string(it["type"]) == PUBLIC_KEY }
                        .mapNotNull { it["alg"]?.jsonPrimitive?.intOrNull },
                excluded = descriptors(root["excludeCredentials"]),
                userVerification = selection?.let { string(it["userVerification"]) },
                attachment = selection?.let { string(it["authenticatorAttachment"]) },
                credProps = (extensions?.get("credProps") as? JsonPrimitive)?.booleanOrNull == true,
            )
        }

    fun parseRequest(json: String): Request =
        parsing {
            val root = Json.parseToJsonElement(json).jsonObject
            Request(
                rpId = string(root["rpId"]),
                challenge = challenge(root),
                allowed = descriptors(root["allowCredentials"]),
                userVerification = string(root["userVerification"]),
            )
        }

    /**
     * The algorithm for a new passkey: the site's first choice among the ones
     * gopass supports, ES256 when it names none, as gopass chooses.
     */
    fun algorithmFor(creation: Creation): CoseAlgorithm {
        if (creation.algorithms.isEmpty()) return CoseAlgorithm.ES256
        return creation.algorithms.firstNotNullOfOrNull(CoseAlgorithm::of)
            ?: throw PasskeyException("none of the requested algorithms is supported")
    }

    /** A new passkey and the response that registers it. */
    data class Registration(
        val passkey: Passkey,
        val responseJson: String,
    )

    /**
     * Makes a passkey for [creation] at [rpId] and the response for the site.
     * [verified] says the user was verified (biometric, PIN or passphrase) in
     * this ceremony; presence is given by choosing the entry.
     */
    fun register(
        creation: Creation,
        rpId: String,
        caller: Caller,
        verified: Boolean,
        random: SecureRandom = SecureRandom(),
    ): Registration {
        if (creation.attachment == "cross-platform") throw PasskeyException("the site asked for a security key")
        if (creation.verificationRequired && !verified) throw PasskeyException("the site requires user verification")
        val passkey =
            Passkey.create(
                rpId = rpId,
                userHandle = creation.userHandle,
                userName = creation.userName,
                userDisplayName = creation.userDisplayName,
                algorithm = algorithmFor(creation),
                random = random,
            )
        val authData = attestedAuthData(passkey, verified)
        val attestation = attestationObject(authData)
        val clientData = clientDataJson("webauthn.create", creation.challenge, caller)
        val response =
            buildJsonObject {
                put("id", Base64Url.encode(passkey.id))
                put("rawId", Base64Url.encode(passkey.id))
                putJsonObject("response") {
                    put("clientDataJSON", Base64Url.encode(clientData))
                    put("authenticatorData", Base64Url.encode(authData))
                    putJsonArray("transports") { add(JsonPrimitive("internal")) }
                    put("publicKey", Base64Url.encode(passkey.key.publicKeyDer()))
                    put("publicKeyAlgorithm", passkey.key.algorithm.id)
                    put("attestationObject", Base64Url.encode(attestation))
                }
                put("authenticatorAttachment", "platform")
                putJsonObject("clientExtensionResults") {
                    if (creation.credProps) putJsonObject("credProps") { put("rk", true) }
                }
                put("type", PUBLIC_KEY)
            }
        return Registration(passkey, response.toString())
    }

    /**
     * The assertion of [passkey] for [request]. The caller has checked that
     * the passkey belongs to the request's RP ID and is allowed by it, and
     * has advanced and stored a counting passkey's counter before.
     */
    fun authenticate(
        request: Request,
        passkey: Passkey,
        caller: Caller,
        verified: Boolean,
    ): String {
        if (request.verificationRequired && !verified) throw PasskeyException("the site requires user verification")
        val authData = authenticatorData(passkey, verified, attested = null)
        val clientData = clientDataJson("webauthn.get", request.challenge, caller)
        val hash = caller.clientDataHash ?: sha256(clientData)
        val signature = passkey.key.sign(authData + hash)
        return buildJsonObject {
            put("id", Base64Url.encode(passkey.id))
            put("rawId", Base64Url.encode(passkey.id))
            putJsonObject("response") {
                put("clientDataJSON", Base64Url.encode(clientData))
                put("authenticatorData", Base64Url.encode(authData))
                put("signature", Base64Url.encode(signature))
                put("userHandle", Base64Url.encode(passkey.userHandle))
            }
            put("authenticatorAttachment", "platform")
            putJsonObject("clientExtensionResults") {}
            put("type", PUBLIC_KEY)
        }.toString()
    }

    /**
     * The passkey of [lines] to answer [request] with: one the site allows,
     * for the right RP ID, the newest when several qualify. Null when none.
     */
    fun choose(
        lines: List<PasskeyLines.Line>,
        rpId: String,
        request: Request,
    ): PasskeyLines.Line? =
        lines
            .filter { it.passkey.rpId == rpId }
            .filter { line -> request.allowed.isEmpty() || request.allowed.any { it.contentEquals(line.passkey.id) } }
            .maxByOrNull { it.passkey.created?.epochSecond ?: Long.MIN_VALUE }

    /** Whether one of [passkeys] is one the site listed as already registered. */
    fun isExcluded(
        creation: Creation,
        passkeys: List<Passkey>,
    ): Boolean = passkeys.any { passkey -> creation.excluded.any { it.contentEquals(passkey.id) } }

    /**
     * The client data, serialized as WebAuthn's "limited verification"
     * algorithm and gopass write it. A privileged browser replaces it with its
     * own; only [Caller.clientDataHash] is signed then.
     */
    internal fun clientDataJson(
        type: String,
        challenge: ByteArray,
        caller: Caller,
    ): ByteArray {
        val out = StringBuilder()
        out.append("{\"type\":").append(quote(type))
        out.append(",\"challenge\":").append(quote(Base64Url.encode(challenge)))
        out.append(",\"origin\":").append(quote(caller.origin))
        out.append(",\"crossOrigin\":false")
        if (!caller.web && caller.packageName != null) {
            out.append(",\"androidPackageName\":").append(quote(caller.packageName))
        }
        out.append('}')
        return out.toString().toByteArray(Charsets.UTF_8)
    }

    /** The authenticator data of a registration: with the AAGUID, the ID and the public key. */
    internal fun attestedAuthData(
        passkey: Passkey,
        verified: Boolean,
    ): ByteArray {
        val attested =
            ByteArrayOutputStream()
                .apply {
                    write(AAGUID)
                    write(Cbor.bigEndian(passkey.id.size.toLong(), 2))
                    write(passkey.id)
                    write(passkey.key.coseKey())
                }.toByteArray()
        return authenticatorData(passkey, verified, attested)
    }

    /** The `none` attestation object gopass makes: nothing is signed. */
    internal fun attestationObject(authData: ByteArray): ByteArray =
        Cbor.map(
            Cbor.text("fmt") to Cbor.text("none"),
            Cbor.text("attStmt") to Cbor.map(),
            Cbor.text("authData") to Cbor.bytes(authData),
        )

    private fun authenticatorData(
        passkey: Passkey,
        verified: Boolean,
        attested: ByteArray?,
    ): ByteArray {
        var flags = FLAG_UP
        if (verified) flags = flags or FLAG_UV
        if (passkey.backupEligible) {
            flags = flags or FLAG_BE
            if (passkey.backupState) flags = flags or FLAG_BS
        }
        if (attested != null) flags = flags or FLAG_AT
        return sha256(passkey.rpId.toByteArray(Charsets.UTF_8)) +
            byteArrayOf(flags.toByte()) +
            Cbor.bigEndian(passkey.signCount, 4) +
            (attested ?: ByteArray(0))
    }

    private fun quote(value: String): String {
        val out = StringBuilder("\"")
        value.forEach { c ->
            when {
                c == '"' -> out.append("\\\"")
                c == '\\' -> out.append("\\\\")
                c.code < 0x20 -> out.append("\\u%04x".format(c.code))
                else -> out.append(c)
            }
        }
        return out.append('"').toString()
    }

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    private fun challenge(root: JsonObject): ByteArray =
        bytes(root["challenge"])?.takeIf { it.isNotEmpty() } ?: throw PasskeyException("challenge is missing")

    private fun descriptors(element: JsonElement?): List<ByteArray> =
        (element as? JsonArray)
            .orEmpty()
            .map { it.jsonObject }
            .filter { string(it["type"]) == PUBLIC_KEY }
            .mapNotNull { bytes(it["id"]) }

    private fun string(element: JsonElement?): String? =
        (element as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

    private fun bytes(element: JsonElement?): ByteArray? = string(element)?.let(Base64Url::decode)

    private fun <T> parsing(block: () -> T): T =
        try {
            block()
        } catch (e: IllegalArgumentException) {
            throw PasskeyException("invalid request: ${e.message}", e)
        }

    private const val MAX_USER_HANDLE = 64

    private fun JsonArray?.orEmpty(): List<JsonElement> = this ?: emptyList()
}
