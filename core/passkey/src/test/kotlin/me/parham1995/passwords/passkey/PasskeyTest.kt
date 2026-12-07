package me.parham1995.passwords.passkey

import com.google.common.truth.Truth.assertThat
import com.google.common.truth.Truth.assertWithMessage
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.time.Instant

class PasskeyTest {
    private val now = Instant.parse("2026-12-07T10:15:30.123Z")

    private fun create(algorithm: CoseAlgorithm = CoseAlgorithm.ES256) =
        Passkey.create("example.com", "handle".toByteArray(), "alice", "Alice", algorithm, now = now)

    @Test
    fun `a new passkey is written with gopass's members in gopass's order`() {
        val line = create().encode()
        val keys = Json.parseToJsonElement(line).jsonObject.keys
        assertThat(keys)
            .containsExactly(
                "v",
                "rpId",
                "userName",
                "userDisplayName",
                "userHandle",
                "credentialId",
                "key",
                "signCount",
                "coseAlg",
                "backupEligible",
                "backupState",
                "creationDate",
            ).inOrder()
        assertThat(line).contains("\"creationDate\":\"2026-12-07T10:15:30Z\"")
        assertThat(line).contains("\"signCount\":0,\"coseAlg\":-7,\"backupEligible\":true,\"backupState\":true")
        assertThat(line).doesNotContain("\n")
    }

    @Test
    fun `every algorithm survives encoding and signs what its public key verifies`() {
        val jca =
            mapOf(
                CoseAlgorithm.ES256 to ("EC" to "SHA256withECDSA"),
                CoseAlgorithm.EdDSA to ("Ed25519" to "Ed25519"),
                CoseAlgorithm.RS256 to ("RSA" to "SHA256withRSA"),
            )
        CoseAlgorithm.entries.forEach { alg ->
            val read = Passkey.decode(create(alg).encode())
            assertThat(read.key.algorithm).isEqualTo(alg)
            val data = "data".toByteArray()
            val (keyType, signature) = jca.getValue(alg)
            val public = KeyFactory.getInstance(keyType).generatePublic(X509EncodedKeySpec(read.key.publicKeyDer()))
            val ok =
                Signature.getInstance(signature).run {
                    initVerify(public)
                    update(data)
                    verify(read.key.sign(data))
                }
            assertWithMessage(alg.name).that(ok).isTrue()
        }
    }

    @Test
    fun `members gopass may add later are kept when the counter moves`() {
        val line = create().encode().removeSuffix("}") + ",\"zFuture\":{\"a\":[1,2]}}"
        val counting = line.replace("\"signCount\":0", "\"signCount\":7")
        val advanced = Passkey.decode(counting).advanced()
        assertThat(advanced.signCount).isEqualTo(8)
        assertThat(advanced.encode()).isEqualTo(counting.replace("\"signCount\":7", "\"signCount\":8"))
    }

    @Test
    fun `a synced passkey does not count`() {
        val passkey = create()
        assertThat(passkey.counting).isFalse()
        assertThat(passkey.advanced()).isSameInstanceAs(passkey)
    }

    @Test
    fun `lines gopass would refuse are refused`() {
        val good = create().encode()
        listOf(
            good.replace("\"v\":1", "\"v\":2"),
            good.replace("\"coseAlg\":-7", "\"coseAlg\":-8"),
            good.replace("\"rpId\":\"example.com\"", "\"rpId\":\"Example.com\""),
            good.replace(Regex("\"userHandle\":\"[^\"]*\""), "\"userHandle\":\"\""),
            "not json",
            "[1]",
        ).forEach { assertThrows(it, PasskeyException::class.java) { Passkey.decode(it) } }
    }

    @Test
    fun `the account name is sanitized as gopass does`() {
        val passkey = Passkey.create("example.com", "h".toByteArray(), "../a/b:c", "", CoseAlgorithm.EdDSA)
        assertThat(passkey.accountName).isEqualTo("_a_b_c")
        val anonymous = Passkey.create("example.com", "h".toByteArray(), " ", "", CoseAlgorithm.EdDSA)
        assertThat(anonymous.accountName).isEqualTo(Base64Url.encode(anonymous.id))
    }

    @Test
    fun `a registration response carries the public key the site stores`() {
        val creation =
            WebAuthn.parseCreation(
                """
                {"rp":{"id":"example.com","name":"Example"},
                 "user":{"id":"aGFuZGxl","name":"alice","displayName":"Alice"},
                 "challenge":"Y2hhbGxlbmdl",
                 "pubKeyCredParams":[{"type":"public-key","alg":-257},{"type":"public-key","alg":-7}],
                 "extensions":{"credProps":true}}
                """.trimIndent(),
            )
        val caller = WebAuthn.Caller("https://example.com", null, null, web = true)
        val registration = WebAuthn.register(creation, "example.com", caller, verified = true)
        val response = Json.parseToJsonElement(registration.responseJson).jsonObject
        val body = response.getValue("response").jsonObject
        assertThat(registration.passkey.key.algorithm).isEqualTo(CoseAlgorithm.RS256)
        assertThat(body.getValue("publicKeyAlgorithm").jsonPrimitive.content).isEqualTo("-257")
        assertThat(response.getValue("clientExtensionResults").toString()).isEqualTo("""{"credProps":{"rk":true}}""")
        val clientData = String(Base64Url.decode(body.getValue("clientDataJSON").jsonPrimitive.content))
        assertThat(clientData)
            .isEqualTo(
                """{"type":"webauthn.create","challenge":"Y2hhbGxlbmdl","origin":"https://example.com","crossOrigin":false}""",
            )
        val authData = Base64Url.decode(body.getValue("authenticatorData").jsonPrimitive.content)
        // UP, UV, BE, BS and AT.
        assertThat(authData[32].toInt() and 0xff).isEqualTo(0x5d)
    }

    @Test
    fun `an app's client data names its package, and a browser's hash is what gets signed`() {
        val passkey = create(CoseAlgorithm.EdDSA)
        val request = WebAuthn.parseRequest("""{"challenge":"Y2hhbGxlbmdl","rpId":"example.com"}""")
        val app = WebAuthn.Caller(RpIds.apkOrigin("cert".toByteArray()), "com.example.app", null, web = false)
        val appResponse = Json.parseToJsonElement(WebAuthn.authenticate(request, passkey, app, verified = true))
        val clientData =
            String(
                Base64Url.decode(
                    appResponse.jsonObject
                        .getValue("response")
                        .jsonObject
                        .getValue("clientDataJSON")
                        .jsonPrimitive.content,
                ),
            )
        assertThat(clientData).endsWith(""","crossOrigin":false,"androidPackageName":"com.example.app"}""")

        val hash = MessageDigest.getInstance("SHA-256").digest("browser's own client data".toByteArray())
        val browser = WebAuthn.Caller("https://example.com", "com.android.chrome", hash, web = true)
        val signed = Json.parseToJsonElement(WebAuthn.authenticate(request, passkey, browser, verified = false))
        val body = signed.jsonObject.getValue("response").jsonObject
        val authData = Base64Url.decode(body.getValue("authenticatorData").jsonPrimitive.content)
        val expected = passkey.key.sign(authData + hash)
        assertThat(body.getValue("signature").jsonPrimitive.content).isEqualTo(Base64Url.encode(expected))
        // UP, BE, BS; no UV.
        assertThat(authData[32].toInt() and 0xff).isEqualTo(0x19)
    }

    @Test
    fun `verification the site requires is not claimed`() {
        val passkey = create()
        val request = WebAuthn.parseRequest("""{"challenge":"Y2g","userVerification":"required"}""")
        val caller = WebAuthn.Caller("https://example.com", null, null, web = true)
        assertThrows(PasskeyException::class.java) { WebAuthn.authenticate(request, passkey, caller, verified = false) }
    }

    @Test
    fun `the allowed passkey is chosen, else the newest`() {
        val old = Passkey.create("example.com", "h".toByteArray(), "a", "", CoseAlgorithm.EdDSA, now = now)
        val new =
            Passkey.create(
                "example.com",
                "h".toByteArray(),
                "a",
                "",
                CoseAlgorithm.EdDSA,
                now = now.plusSeconds(60),
            )
        val other =
            Passkey.create(
                "other.com",
                "h".toByteArray(),
                "a",
                "",
                CoseAlgorithm.EdDSA,
                now = now.plusSeconds(120),
            )
        val lines = listOf(PasskeyLines.Line(1, old), PasskeyLines.Line(2, new), PasskeyLines.Line(3, other))
        val any = WebAuthn.Request("example.com", byteArrayOf(1), emptyList(), null)
        assertThat(WebAuthn.choose(lines, "example.com", any)?.passkey).isSameInstanceAs(new)
        val allowOld = any.copy(allowed = listOf(old.id))
        assertThat(WebAuthn.choose(lines, "example.com", allowOld)?.passkey).isSameInstanceAs(old)
        val allowNone = any.copy(allowed = listOf(byteArrayOf(9)))
        assertThat(WebAuthn.choose(lines, "example.com", allowNone)).isNull()
    }
}
