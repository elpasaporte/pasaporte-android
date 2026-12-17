package me.parham1995.passwords.crypto

import kage.Age
import kage.Identity
import kage.Recipient
import kage.crypto.mlkem.MlKem768X25519Identity
import kage.crypto.mlkem.MlKem768X25519Recipient
import kage.crypto.x25519.X25519Identity
import kage.crypto.x25519.X25519Recipient
import kage.errors.IncorrectIdentityException
import kage.errors.NoIdentitiesException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

/**
 * The entries of a gopass store made with `gopass init --crypto age`.
 *
 * gopass writes each entry as binary age v1, encrypted for every recipient in
 * the governing `.age-recipients`. This phone has its own identity, made here
 * and never copied off it; the desktop adds the phone's recipient to the
 * store, and the phone encrypts for everyone the file names.
 *
 * Two recipient types are written: X25519 (`age1…`) and the hybrid
 * post-quantum ML-KEM-768 + X25519 (`age1pq1…`). A recipient of any other
 * type (a hardware plugin's `age1tag1…`, an SSH key) is refused rather than
 * skipped: encrypting for fewer recipients than the file names would lock
 * them out of the entry. A list that mixes the two kinds is refused as age
 * refuses it, because the classic recipient would leave the file open to a
 * quantum computer; so a store is one kind, and the phone's identity must be
 * the kind its store uses ([isPostQuantum]).
 */
object AgeCrypto {
    /** An identity and its recipient. Wipe [identity] once it is sealed. */
    class NewIdentity(
        /** `AGE-SECRET-KEY-1…` or `AGE-SECRET-KEY-PQ-1…`, as age-keygen prints it. */
        val identity: CharArray,
        /** `age1…` or `age1pq1…`, to add to the store's `.age-recipients`. */
        val recipient: String,
    )

    /**
     * A new identity for this phone: the hybrid ML-KEM-768 + X25519 kind when
     * [postQuantum] (age-keygen's default since age 1.4), else X25519 (what
     * `gopass age identities keygen` makes). It must match the store's kind.
     */
    fun newIdentity(postQuantum: Boolean): NewIdentity =
        if (postQuantum) {
            val id = MlKem768X25519Identity.new()
            NewIdentity(id.encodeToString().toCharArray(), id.recipient().encodeToString())
        } else {
            val id = X25519Identity.new()
            NewIdentity(id.encodeToString().uppercase().toCharArray(), id.recipient().encodeToString())
        }

    /** The recipient of [identity], to show and to check against `.age-recipients`. */
    fun recipientOf(identity: CharArray): String =
        when (val id = parseIdentity(identity)) {
            is X25519Identity -> id.recipient().encodeToString()
            is MlKem768X25519Identity -> id.recipient().encodeToString()
            else -> error("unreachable: parseIdentity makes only these two")
        }

    /** Encrypts [plain] for every one of [recipients]; the caller wipes [plain]. */
    fun encrypt(
        plain: ByteArray,
        recipients: List<String>,
    ): ByteArray {
        require(recipients.isNotEmpty()) { "no recipients" }
        val parsed = recipients.map(::parseRecipient)
        if (recipients.any(::isPostQuantum) && !recipients.all(::isPostQuantum)) throw MixedRecipients()
        val out = ByteArrayOutputStream()
        Age.encryptStream(parsed, out, false).use { it.write(plain) }
        return out.toByteArray()
    }

    /** Decrypts an entry with this phone's [identity]. */
    fun decrypt(
        ciphertext: ByteArray,
        identity: CharArray,
    ): ByteArray {
        val id = parseIdentity(identity)
        val out = ByteArrayOutputStream()
        try {
            Age.decryptStream(listOf(id), ByteArrayInputStream(ciphertext), out)
        } catch (e: IncorrectIdentityException) {
            throw NotForThisIdentity(e)
        } catch (e: NoIdentitiesException) {
            throw NotForThisIdentity(e)
        }
        return out.toByteArray()
    }

    /** Whether [recipient] is the hybrid post-quantum kind (`age1pq1…`). */
    fun isPostQuantum(recipient: String): Boolean = recipient.startsWith(PQ_RECIPIENT)

    /** Whether [line] is a recipient this phone can encrypt for. */
    fun canEncryptFor(line: String): Boolean = runCatching { parseRecipient(line) }.isSuccess

    private fun parseRecipient(line: String): Recipient =
        when {
            line.startsWith(PQ_RECIPIENT) -> MlKem768X25519Recipient.decode(line)
            line.startsWith(X25519_RECIPIENT) && !line.startsWith(TAG_RECIPIENT) -> X25519Recipient.decode(line)
            else -> throw UnsupportedRecipient(line)
        }

    // kage parses an identity only from a String; the copy is left for the
    // collector, which is the best a JVM allows.
    private fun parseIdentity(identity: CharArray): Identity {
        val text = String(identity).trim()
        return when {
            text.startsWith(PQ_IDENTITY, ignoreCase = true) -> MlKem768X25519Identity.decode(text.uppercase())
            text.startsWith(X25519_IDENTITY, ignoreCase = true) -> X25519Identity.decode(text.uppercase())
            else -> throw IllegalArgumentException("not an age identity")
        }
    }

    private const val X25519_RECIPIENT = "age1"
    private const val PQ_RECIPIENT = "age1pq1"
    private const val TAG_RECIPIENT = "age1tag1"
    private const val X25519_IDENTITY = "AGE-SECRET-KEY-1"
    private const val PQ_IDENTITY = "AGE-SECRET-KEY-PQ-1"
}

/** The entry is not encrypted for this phone's identity: the desktop has to add its recipient. */
class NotForThisIdentity(
    cause: Throwable,
) : Exception("this entry is not encrypted for this phone", cause)

/** Post-quantum and classic recipients in one list, which age refuses; see [AgeCrypto]. */
class MixedRecipients : Exception("post-quantum and classic age recipients cannot be mixed in one store")

/** A recipient this phone cannot encrypt for; see [AgeCrypto]. */
class UnsupportedRecipient(
    val recipient: String,
) : Exception("cannot encrypt for ${recipient.take(RECIPIENT_SHOWN)}…: not an X25519 or ML-KEM age recipient")

private const val RECIPIENT_SHOWN = 12
