package me.parham1995.passwords.credman

import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import me.parham1995.passwords.crypto.PgpException
import me.parham1995.passwords.data.CommitMessages
import me.parham1995.passwords.data.MissingRecipients
import me.parham1995.passwords.data.PasswordRepository
import me.parham1995.passwords.passkey.PasskeyException
import me.parham1995.passwords.passkey.PasskeyLines
import me.parham1995.passwords.passkey.RpIds
import me.parham1995.passwords.passkey.WebAuthn
import me.parham1995.passwords.store.PasskeyNames
import me.parham1995.passwords.unlock.Unlocker
import me.parham1995.passwords.unlock.UnlockingViewModel
import javax.inject.Inject

/**
 * Signs in with a passkey kept in the store, or makes one there, for
 * Android's sign-in sheet. The passkeys are gopass's: the same entries
 * (`passkeys/<rp-id>/<account>`), lines and commits, so the desktop and the
 * phone share them through git.
 *
 * Every use is verified: the unlock that decrypts the entry asks for a
 * fingerprint or the passphrase, and when the passphrase was still
 * remembered, [verifying] asks for a fingerprint or the screen lock first.
 */
@HiltViewModel
class PasskeyViewModel
    @Inject
    constructor(
        repository: PasswordRepository,
        unlocker: Unlocker,
    ) : UnlockingViewModel(repository, unlocker) {
        sealed interface Outcome {
            data class Signed(
                val json: String,
            ) : Outcome

            data class Registered(
                val json: String,
            ) : Outcome

            data class Failed(
                val message: String,
                /** The site already has a passkey of this account here: WebAuthn's InvalidStateError. */
                val excluded: Boolean = false,
            ) : Outcome

            data object Cancelled : Outcome
        }

        /** What the user confirms before a passkey is made. */
        data class Confirm(
            val rpId: String,
            val account: String,
            val destination: String,
            /** The asking app, when it is not a browser showing [rpId]'s page. */
            val app: String?,
        )

        private sealed interface Pending {
            data class Get(
                val name: String,
                val request: WebAuthn.Request,
                val rpId: String,
                val caller: WebAuthn.Caller,
            ) : Pending

            data class Create(
                val creation: WebAuthn.Creation,
                val rpId: String,
                val caller: WebAuthn.Caller,
                val destination: String,
            ) : Pending
        }

        private val _outcome = MutableStateFlow<Outcome?>(null)
        val outcome: StateFlow<Outcome?> = _outcome.asStateFlow()

        private val _confirm = MutableStateFlow<Confirm?>(null)
        val confirm: StateFlow<Confirm?> = _confirm.asStateFlow()

        private val _verifying = MutableStateFlow(false)

        /** True while the user must pass a fingerprint or screen-lock check. */
        val verifying: StateFlow<Boolean> = _verifying.asStateFlow()

        private var pending: Pending? = null

        /** What runs once the user is verified: signing, or making the passkey. */
        private var afterVerify: (suspend () -> Outcome)? = null

        /** Signs [requestJson] with a passkey from the entry [name], which the sign-in sheet offered. */
        fun get(
            name: String,
            requestJson: String,
            caller: WebAuthn.Caller,
        ) {
            if (pending != null) return
            val result =
                runCatching {
                    val request = WebAuthn.parseRequest(requestJson)
                    val rpId = rpIdFor(caller, request.rpId)
                    if (PasskeyNames.rpIdOf(name) != rpId) throw PasskeyException("$name holds no passkey for $rpId")
                    Pending.Get(name, request, rpId, caller)
                }
            result.onFailure { fail(it) }.onSuccess {
                pending = it
                unlock(it.name)
            }
        }

        /** Prepares a passkey for [requestJson]; nothing is made before the user confirms. */
        fun create(
            requestJson: String,
            caller: WebAuthn.Caller,
        ) {
            if (pending != null) return
            viewModelScope.launch {
                try {
                    if (repository.items.value.isEmpty()) repository.refresh()
                    val creation = WebAuthn.parseCreation(requestJson)
                    val rpId = rpIdFor(caller, creation.rpId)
                    // Refused now rather than after the unlock.
                    WebAuthn.algorithmFor(creation)
                    if (creation.attachment ==
                        "cross-platform"
                    ) {
                        throw PasskeyException("the site asked for a security key")
                    }
                    val account =
                        listOf(creation.userName, creation.userDisplayName)
                            .map(PasskeyNames::sanitize)
                            .firstOrNull { it.isNotEmpty() }
                            ?: throw PasskeyException("the site named no account")
                    val destination = PasskeyNames.secretName(rpId, account)
                    pending = Pending.Create(creation, rpId, caller, destination)
                    val label = creation.userName.ifBlank { creation.userDisplayName }
                    _confirm.value = Confirm(rpId, label, destination, caller.packageName.takeUnless { caller.web })
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    fail(e)
                }
            }
        }

        fun confirmCreate() {
            val create = pending as? Pending.Create ?: return
            _confirm.value = null
            unlock(create.destination)
        }

        fun cancel() {
            _confirm.value = null
            _outcome.value = Outcome.Cancelled
        }

        override fun onUnlocked(passphrase: CharArray?) {
            viewModelScope.launch {
                try {
                    val next =
                        when (val p = pending) {
                            is Pending.Get -> prepareGet(p, passphrase)
                            is Pending.Create -> prepareCreate(p, passphrase)
                            null -> return@launch
                        }
                    if (userVerified) {
                        _outcome.value = next()
                    } else {
                        afterVerify = next
                        _verifying.value = true
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    fail(e)
                } finally {
                    passphrase?.fill('\u0000')
                }
            }
        }

        override fun onUnlockFailed(message: String) {
            _outcome.value = if (message == "Locked") Outcome.Cancelled else Outcome.Failed(message)
        }

        /** The answer of the fingerprint or screen-lock check [verifying] asked for. */
        fun onVerified(passed: Boolean) {
            _verifying.value = false
            val next = afterVerify ?: return
            afterVerify = null
            if (!passed) {
                _outcome.value = Outcome.Cancelled
                return
            }
            viewModelScope.launch {
                _outcome.value =
                    try {
                        next()
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        failure(e)
                    }
            }
        }

        /** Decrypts the entry and picks its passkey; returns what signs once the user is verified. */
        private suspend fun prepareGet(
            p: Pending.Get,
            passphrase: CharArray?,
        ): suspend () -> Outcome {
            val text = repository.openText(p.name, passphrase)
            val read = withContext(Dispatchers.Default) { PasskeyLines.read(text) }
            val line =
                WebAuthn.choose(read.lines, p.rpId, p.request)
                    ?: throw PasskeyException(
                        (listOf("No passkey in ${p.name} that ${p.rpId} accepts") + read.errors).joinToString("; "),
                    )
            return {
                var passkey = line.passkey
                if (passkey.counting) {
                    // A counting passkey's next value is stored before it is used, as gopass does.
                    passkey = passkey.advanced()
                    repository.saveText(
                        p.name,
                        PasskeyLines.replace(text, line.index, passkey),
                        CommitMessages.passkey(p.name),
                    )
                }
                val json =
                    withContext(
                        Dispatchers.Default,
                    ) { WebAuthn.authenticate(p.request, passkey, p.caller, verified = true) }
                Outcome.Signed(json)
            }
        }

        /**
         * Reads the passkeys the store has for the site: one the site lists as
         * registered refuses the request, and a new one joins the entry of the
         * same account. Returns what makes and stores it once the user is verified.
         */
        private suspend fun prepareCreate(
            p: Pending.Create,
            passphrase: CharArray?,
        ): suspend () -> Outcome {
            val texts =
                PasskeyNames.namesFor(repository.items.value, p.rpId).mapNotNull { item ->
                    // An entry this key cannot open is skipped, as gopass skips it.
                    runCatching { item.name to repository.openText(item.name, passphrase) }.getOrNull()
                }
            val stored = texts.map { (name, text) -> name to PasskeyLines.read(text).lines.map { it.passkey } }
            if (WebAuthn.isExcluded(p.creation, stored.flatMap { it.second })) {
                return { Outcome.Failed("A passkey for this account is already in the store", excluded = true) }
            }
            // The account's own entry, when the store has one: gopass adds the new passkey there.
            val existing =
                stored
                    .firstOrNull { (name, passkeys) ->
                        PasskeyNames.isOwn(name) &&
                            passkeys.any { it.rpId == p.rpId && it.userHandle.contentEquals(p.creation.userHandle) }
                    }?.first
            val target = existing ?: p.destination
            val text = texts.firstOrNull { it.first == target }?.second
            if (text == null &&
                repository.exists(target)
            ) {
                throw PasskeyException("$target cannot be opened with this key")
            }
            return {
                val registration =
                    withContext(Dispatchers.Default) {
                        WebAuthn.register(p.creation, p.rpId, p.caller, verified = true)
                    }
                repository.saveText(
                    target,
                    PasskeyLines.append(text.orEmpty(), registration.passkey),
                    CommitMessages.passkey(target),
                )
                Outcome.Registered(registration.responseJson)
            }
        }

        /**
         * The RP ID of a request: from a browser, checked against the page's
         * origin; from an app, as the app names it -- the site checks the
         * app's certificate hash in the client data.
         */
        private fun rpIdFor(
            caller: WebAuthn.Caller,
            requested: String?,
        ): String =
            if (caller.web) {
                RpIds.resolve(caller.origin, requested)
            } else {
                val rpId = requested ?: throw PasskeyException("the app named no RP ID")
                RpIds.canonical(rpId)?.takeIf { it == rpId } ?: throw PasskeyException("invalid RP ID \"$rpId\"")
            }

        private fun fail(e: Throwable) {
            _outcome.value = failure(e)
        }

        private fun failure(e: Throwable): Outcome.Failed =
            Outcome.Failed(
                when (e) {
                    is MissingRecipients -> "No public key for ${e.ids.joinToString()}"
                    is PgpException -> e.message ?: "Could not decrypt"
                    else -> e.message ?: "Passkey failed"
                },
            )
    }
