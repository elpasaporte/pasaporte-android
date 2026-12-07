package me.parham1995.passwords.passkey

import java.io.ByteArrayOutputStream
import java.util.Base64

/** WebAuthn's base64url: no padding when written, padding accepted when read. */
internal object Base64Url {
    private val encoder = Base64.getUrlEncoder().withoutPadding()
    private val decoder = Base64.getUrlDecoder()

    fun encode(bytes: ByteArray): String = encoder.encodeToString(bytes)

    fun decode(text: String): ByteArray {
        if ('\r' in text || '\n' in text) throw PasskeyException("invalid base64url value: line break")
        return try {
            decoder.decode(text)
        } catch (e: IllegalArgumentException) {
            throw PasskeyException("invalid base64url value", e)
        }
    }
}

/**
 * The CBOR that WebAuthn needs, written in CTAP2's canonical form: shortest
 * heads, map keys sorted by major type, then length, then bytes. gopass's
 * `cbor.go` writes the same bytes.
 */
internal object Cbor {
    private const val MAJOR_UINT = 0
    private const val MAJOR_NEGATIVE = 1
    private const val MAJOR_BYTES = 2
    private const val MAJOR_TEXT = 3
    private const val MAJOR_MAP = 5

    fun int(value: Long): ByteArray = if (value < 0) head(MAJOR_NEGATIVE, -1 - value) else head(MAJOR_UINT, value)

    fun bytes(value: ByteArray): ByteArray = head(MAJOR_BYTES, value.size.toLong()) + value

    fun text(value: String): ByteArray {
        val utf8 = value.toByteArray(Charsets.UTF_8)
        return head(MAJOR_TEXT, utf8.size.toLong()) + utf8
    }

    fun map(vararg pairs: Pair<ByteArray, ByteArray>): ByteArray {
        val sorted =
            pairs.sortedWith { a, b ->
                val (ka, kb) = a.first to b.first
                val majorA = (ka[0].toInt() and 0xff) ushr 5
                val majorB = (kb[0].toInt() and 0xff) ushr 5
                when {
                    majorA != majorB -> majorA - majorB
                    ka.size != kb.size -> ka.size - kb.size
                    else -> compareUnsigned(ka, kb)
                }
            }
        val out = ByteArrayOutputStream()
        out.write(head(MAJOR_MAP, pairs.size.toLong()))
        sorted.forEach { (key, value) ->
            out.write(key)
            out.write(value)
        }
        return out.toByteArray()
    }

    private fun compareUnsigned(
        a: ByteArray,
        b: ByteArray,
    ): Int {
        for (i in a.indices) {
            val diff = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (diff != 0) return diff
        }
        return 0
    }

    private fun head(
        major: Int,
        argument: Long,
    ): ByteArray {
        val type = major shl 5
        return when {
            argument < 24 -> byteArrayOf((type or argument.toInt()).toByte())
            argument <= 0xff -> byteArrayOf((type or 24).toByte(), argument.toByte())
            argument <= 0xffff -> byteArrayOf((type or 25).toByte()) + bigEndian(argument, 2)
            argument <= 0xffffffffL -> byteArrayOf((type or 26).toByte()) + bigEndian(argument, 4)
            else -> byteArrayOf((type or 27).toByte()) + bigEndian(argument, 8)
        }
    }

    fun bigEndian(
        value: Long,
        size: Int,
    ): ByteArray = ByteArray(size) { i -> (value ushr (8 * (size - 1 - i))).toByte() }
}

/** A passkey that cannot be read, made or used. */
class PasskeyException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)
