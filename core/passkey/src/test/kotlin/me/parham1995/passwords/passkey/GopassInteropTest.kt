package me.parham1995.passwords.passkey

import com.google.common.truth.Truth.assertThat
import com.google.common.truth.Truth.assertWithMessage
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import me.parham1995.passwords.store.PasskeyNames
import org.junit.Test
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Against `gopass-1.17.6.json`, formato's shared vectors (`VECTORS_REF` names
 * the formato commit; `just vectors` updates both): passkeys made by gopass's
 * own `pkg/passkey` v1.17.6 (test keys, made for this file), with the
 * authenticator data, attestation object, client data, signatures and
 * ceremony JSON gopass computed for them. Reading those lines here must give
 * the same bytes.
 */
class GopassInteropTest {
    private val fixtures =
        Json
            .parseToJsonElement(javaClass.getResource("/gopass-1.17.6.json")!!.readText())
            .jsonObject
            .mapValues { (_, value) -> value.jsonObject.mapValues { it.value.jsonPrimitive.content } }

    private val browser = WebAuthn.Caller("https://example.com", null, null, web = true)

    @Test
    fun `the vectors hold every algorithm gopass makes`() {
        // Every other test runs over the file's members: a missing one would pass in silence.
        assertThat(fixtures.keys).containsExactly("ES256", "EdDSA", "RS256")
    }

    @Test
    fun `reads every gopass line and writes it back unchanged`() {
        fixtures.forEach { (alg, f) ->
            val passkey = Passkey.decode(f.getValue("line"))
            assertThat(passkey.key.algorithm.name).isEqualTo(alg)
            assertThat(passkey.rpId).isEqualTo("example.com")
            assertThat(passkey.userDisplayName).isEqualTo("Alice & Bob")
            assertThat(passkey.encode()).isEqualTo(f.getValue("line"))
            // The key gopass wrote, as this side writes it: a new line reads like one of gopass's.
            val key = Regex("\"key\":\"([^\"]+)\"").find(f.getValue("line"))!!.groupValues[1]
            assertWithMessage(alg).that(Base64Url.encode(passkey.key.pkcs8())).isEqualTo(key)
        }
    }

    @Test
    fun `reads gopass's PKCS#8 keys and writes them back in Go's encoding`() {
        fixtures.forEach { (alg, f) ->
            val key = PasskeyKey.parse(unhex(f.getValue("privateKey")))
            assertWithMessage(alg).that(key.algorithm.name).isEqualTo(alg)
            assertWithMessage(alg).that(hex(key.pkcs8())).isEqualTo(f.getValue("privateKey"))
            assertWithMessage(alg).that(hex(key.publicKeyDer())).isEqualTo(f.getValue("publicKey"))
            assertWithMessage(alg)
                .that(hex(Passkey.decode(f.getValue("line")).key.pkcs8()))
                .isEqualTo(f.getValue("privateKey"))
        }
    }

    @Test
    fun `reads and writes a secret as gopass does`() {
        fixtures.forEach { (alg, f) ->
            val read = PasskeyLines.read(f.getValue("secret"))
            assertWithMessage(alg).that(read.errors).isEmpty()
            assertWithMessage(alg).that(read.lines.map { it.passkey.encode() }).containsExactly(f.getValue("line"))
            val passkey = Passkey.decode(f.getValue("line"))
            assertWithMessage(alg).that(PasskeyLines.append("", passkey)).isEqualTo(f.getValue("secret"))
        }
    }

    @Test
    fun `makes gopass's authenticator data and attestation object`() {
        fixtures.forEach { (alg, f) ->
            val passkey = Passkey.decode(f.getValue("line"))
            val authData = WebAuthn.attestedAuthData(passkey, verified = true)
            assertWithMessage(alg).that(hex(authData)).isEqualTo(f.getValue("attestedAuthData"))
            assertWithMessage(
                alg,
            ).that(hex(WebAuthn.attestationObject(authData))).isEqualTo(f.getValue("attestationObject"))
            assertWithMessage(alg).that(hex(passkey.key.publicKeyDer())).isEqualTo(f.getValue("publicKey"))
        }
    }

    @Test
    fun `serializes client data as gopass does`() {
        val clientData = WebAuthn.clientDataJson("webauthn.get", "challenge-bytes".toByteArray(), browser)
        fixtures.values.forEach { assertThat(String(clientData)).isEqualTo(it.getValue("clientDataJSON")) }
    }

    @Test
    fun `signs an assertion gopass would make`() {
        val request = WebAuthn.Request("example.com", "challenge-bytes".toByteArray(), emptyList(), null)
        fixtures.forEach { (alg, f) ->
            val passkey = Passkey.decode(f.getValue("line"))
            val response = Json.parseToJsonElement(WebAuthn.authenticate(request, passkey, browser, verified = true))
            val body = response.jsonObject.getValue("response").jsonObject
            val authData = Base64Url.decode(body.getValue("authenticatorData").jsonPrimitive.content)
            val signature = Base64Url.decode(body.getValue("signature").jsonPrimitive.content)
            assertWithMessage(alg).that(hex(authData)).isEqualTo(f.getValue("assertAuthData"))
            if (passkey.key.algorithm == CoseAlgorithm.ES256) {
                // ECDSA signatures differ every time; this one and gopass's must verify.
                val signed = authData + sha256(f.getValue("clientDataJSON"))
                assertThat(verifies(passkey, signed, signature)).isTrue()
                assertThat(verifies(passkey, signed, unhex(f.getValue("signature")))).isTrue()
            } else {
                // Ed25519 and RSA PKCS#1 v1.5 are deterministic: the very same bytes.
                assertWithMessage(alg).that(hex(signature)).isEqualTo(f.getValue("signature"))
            }
        }
    }

    @Test
    fun `answers gopass's request options with gopass's authentication response`() {
        fixtures.forEach { (alg, f) ->
            val request = WebAuthn.parseRequest(f.getValue("requestOptions"))
            assertWithMessage(alg).that(String(request.challenge)).isEqualTo("challenge-bytes")
            val line = PasskeyLines.read(f.getValue("secret")).lines
            val passkey = WebAuthn.choose(line, request.rpId!!, request)!!.passkey
            val ours = WebAuthn.authenticate(request, passkey, browser, verified = true)
            val theirs = f.getValue("authenticationResponse")
            if (passkey.key.algorithm == CoseAlgorithm.ES256) {
                // Everything but the random ECDSA signature is the same text; gopass's signature verifies.
                assertWithMessage(alg).that(withoutSignature(ours)).isEqualTo(withoutSignature(theirs))
                val body =
                    Json
                        .parseToJsonElement(theirs)
                        .jsonObject
                        .getValue("response")
                        .jsonObject
                val signed =
                    Base64Url.decode(body.getValue("authenticatorData").jsonPrimitive.content) +
                        sha256(f.getValue("clientDataJSON"))
                val signature = Base64Url.decode(body.getValue("signature").jsonPrimitive.content)
                assertWithMessage(alg).that(verifies(passkey, signed, signature)).isTrue()
            } else {
                assertWithMessage(alg).that(ours).isEqualTo(theirs)
            }
        }
    }

    @Test
    fun `makes gopass's registration for the passkey it registered`() {
        fixtures.forEach { (alg, f) ->
            val creation = WebAuthn.parseCreation(f.getValue("creationOptions"))
            assertWithMessage(alg).that(String(creation.challenge)).isEqualTo("registration-challenge")
            assertWithMessage(alg).that(WebAuthn.algorithmFor(creation).name).isEqualTo(alg)
            val passkey = Passkey.decode(f.getValue("registrationLine"))
            val authData = WebAuthn.attestedAuthData(passkey, verified = true)
            val clientData = WebAuthn.clientDataJson("webauthn.create", creation.challenge, browser)
            val response = Json.parseToJsonElement(f.getValue("registrationResponse")).jsonObject
            val body = response.getValue("response").jsonObject

            fun member(name: String) = body.getValue(name).jsonPrimitive.content
            assertWithMessage(
                alg,
            ).that(response.getValue("id").jsonPrimitive.content).isEqualTo(Base64Url.encode(passkey.id))
            assertWithMessage(alg).that(member("clientDataJSON")).isEqualTo(Base64Url.encode(clientData))
            assertWithMessage(alg).that(member("authenticatorData")).isEqualTo(Base64Url.encode(authData))
            assertWithMessage(alg).that(member("publicKey")).isEqualTo(Base64Url.encode(passkey.key.publicKeyDer()))
            assertWithMessage(alg)
                .that(member("attestationObject"))
                .isEqualTo(Base64Url.encode(WebAuthn.attestationObject(authData)))
        }
    }

    @Test
    fun `registers a passkey with gopass's response, line, secret and entry name`() {
        fixtures.forEach { (alg, f) ->
            val creation = WebAuthn.parseCreation(f.getValue("creationOptions"))
            val registration = WebAuthn.register(creation, creation.rpId!!, browser, verified = true)
            // A new key and credential ID each time: the same members in the same order, the same fixed values.
            assertWithMessage(alg)
                .that(shape(Json.parseToJsonElement(registration.responseJson)))
                .isEqualTo(shape(Json.parseToJsonElement(f.getValue("registrationResponse"))))
            assertWithMessage(alg)
                .that(shape(Json.parseToJsonElement(registration.passkey.encode())))
                .isEqualTo(shape(Json.parseToJsonElement(f.getValue("registrationLine"))))
            val theirs = Passkey.decode(f.getValue("registrationLine"))
            assertWithMessage(alg).that(PasskeyLines.append("", theirs)).isEqualTo(f.getValue("registrationSecret"))
            assertWithMessage(alg)
                .that(PasskeyNames.secretName(registration.passkey.rpId, registration.passkey.accountName))
                .isEqualTo(f.getValue("registrationEntry"))
        }
    }

    /** [json] with the members that come from the new key, ID or time replaced by their names. */
    private fun shape(json: JsonElement): JsonElement =
        when (json) {
            is JsonObject ->
                JsonObject(
                    json.mapValues { (name, value) ->
                        if (name in RANDOM_MEMBERS) JsonPrimitive(name) else shape(value)
                    },
                )
            is JsonArray -> JsonArray(json.map(::shape))
            else -> json
        }

    private fun withoutSignature(response: String): String =
        Regex("\"signature\":\"[^\"]+\"").replace(response, "\"signature\":\"\"")

    private fun verifies(
        passkey: Passkey,
        data: ByteArray,
        signature: ByteArray,
    ): Boolean {
        val public = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(passkey.key.publicKeyDer()))
        return Signature.getInstance("SHA256withECDSA").run {
            initVerify(public)
            update(data)
            verify(signature)
        }
    }

    private fun sha256(text: String) = MessageDigest.getInstance("SHA-256").digest(text.toByteArray())

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    private fun unhex(text: String) = text.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private companion object {
        val RANDOM_MEMBERS =
            setOf(
                "id",
                "rawId",
                "authenticatorData",
                "publicKey",
                "attestationObject",
                "credentialId",
                "key",
                "creationDate",
            )
    }
}
