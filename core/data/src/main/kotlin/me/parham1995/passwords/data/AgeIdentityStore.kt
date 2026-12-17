package me.parham1995.passwords.data

import me.parham1995.passwords.data.security.KeystoreBox
import java.io.File
import javax.crypto.Cipher

/**
 * This phone's age identity, for a gopass age store.
 *
 * The identity is made on the phone and never leaves it: it is kept sealed by
 * a Keystore key that only a strong biometric can use, so a copy of the app's
 * files opens nothing. Its recipient is kept in the clear, to show it and add
 * it to the store's `.age-recipients` on a desktop. Android destroys the key
 * when a new fingerprint is enrolled; the identity is then lost, and a new
 * one must be made and added to the store in place of the old recipient.
 */
class AgeIdentityStore(
    private val dir: File,
    val box: KeystoreBox,
) {
    private val sealedFile get() = File(dir, "identity.sealed")
    private val recipientFile get() = File(dir, "recipient")

    /** The recipient to add to `.age-recipients`; null before an identity is made. */
    fun recipient(): String? = recipientFile.takeIf { it.isFile && sealedFile.isFile }?.readText()?.trim()

    fun sealed(): ByteArray? = sealedFile.takeIf { it.isFile }?.readBytes()

    /** Seals [identity] with [cipher], which a biometric prompt has just unlocked. */
    fun store(
        cipher: Cipher,
        identity: CharArray,
        recipient: String,
    ) {
        dir.mkdirs()
        val sealed = box.seal(cipher, PassphraseCache.encode(identity))
        File(dir, "identity.sealed.tmp").apply { writeBytes(sealed) }.renameTo(sealedFile)
        recipientFile.writeText(recipient + "\n")
    }

    fun open(
        cipher: Cipher,
        sealed: ByteArray,
    ): CharArray = PassphraseCache.decode(box.open(cipher, sealed))

    /** Forgets the identity and its key; entries sealed only for it are lost to this phone. */
    fun delete() {
        sealedFile.delete()
        recipientFile.delete()
        box.delete()
    }

    companion object {
        /** The key under which an opened identity is remembered in [PassphraseCache]. */
        const val CACHE_KEY = "age-identity"
    }
}
