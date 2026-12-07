package me.parham1995.passwords.passkey

import com.google.common.truth.Truth.assertThat
import com.google.common.truth.Truth.assertWithMessage
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Test
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Against `gopass-1.17.6.json`: passkeys made by gopass's own `pkg/passkey`
 * v1.17.6 (test keys, made for this file), with the authenticator data,
 * attestation object, client data and signatures gopass computed for them.
 * Reading those lines here must give the same bytes.
 */
class GopassInteropTest {
    private val fixtures =
        Json
            .parseToJsonElement(javaClass.getResource("/gopass-1.17.6.json")!!.readText())
            .jsonObject
            .mapValues { (_, value) -> value.jsonObject.mapValues { it.value.jsonPrimitive.content } }

    private val browser = WebAuthn.Caller("https://example.com", null, null, web = true)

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
                // ECDSA signatures differ every time; this one must verify.
                assertThat(verifies(passkey, authData + sha256(f.getValue("clientDataJSON")), signature)).isTrue()
            } else {
                // Ed25519 and RSA PKCS#1 v1.5 are deterministic: the very same bytes.
                assertWithMessage(alg).that(hex(signature)).isEqualTo(f.getValue("signature"))
            }
        }
    }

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
}
