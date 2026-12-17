package me.parham1995.passwords.store

import java.io.File

/**
 * How a store's entries are encrypted, and so what its files are called.
 *
 * gopass's two backends lay a store out the same way: one file per entry, and
 * a recipients file that governs its folder and every folder below it that
 * has none of its own. Only the names differ. gopass converts a whole store
 * at once, so one store never mixes the two.
 */
enum class StoreFormat(
    /** The extension of an entry's file. */
    val extension: String,
    /** The file that names the recipients of a folder. */
    val recipientsFile: String,
) {
    /** OpenPGP, as `pass` and gopass's default backend write it. */
    GPG(".gpg", ".gpg-id"),

    /** age, as gopass's `--crypto age` backend writes it. */
    AGE(".age", ".age-recipients"),
    ;

    companion object {
        /** AGE when the store's top has a `.age-recipients`, else GPG. */
        fun detect(root: File): StoreFormat = if (File(root, AGE.recipientsFile).isFile) AGE else GPG
    }
}
