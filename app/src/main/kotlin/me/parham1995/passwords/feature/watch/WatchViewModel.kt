package me.parham1995.passwords.feature.watch

import androidx.lifecycle.viewModelScope
import com.google.android.gms.common.api.ApiException
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import me.parham1995.passwords.crypto.PgpException
import me.parham1995.passwords.data.PasswordRepository
import me.parham1995.passwords.data.SettingsStore
import me.parham1995.passwords.store.PasskeyNames
import me.parham1995.passwords.store.reloj.Account
import me.parham1995.passwords.store.reloj.AccountsPayload
import me.parham1995.passwords.unlock.Unlocker
import me.parham1995.passwords.unlock.UnlockingViewModel
import me.parham1995.passwords.watch.WatchLink
import javax.inject.Inject

/**
 * Picks the entries whose one-time codes go to reloj on the watch, and sends
 * them. The choice is kept as names only; a send decrypts just the picked
 * entries and keeps nothing of them after the message is out.
 */
@HiltViewModel
class WatchViewModel
    @Inject
    constructor(
        repository: PasswordRepository,
        unlocker: Unlocker,
        private val settings: SettingsStore,
        private val link: WatchLink,
    ) : UnlockingViewModel(repository, unlocker) {
        sealed interface State {
            data object Idle : State

            data object Sending : State

            data class Sent(
                val accounts: Int,
                val watches: Int,
                /** Picked entries with no TOTP URI the watch can use, or that could not be decrypted. */
                val skipped: List<String>,
            ) : State

            data class Failed(
                val message: String,
            ) : State
        }

        private val _state = MutableStateFlow<State>(State.Idle)
        val state: StateFlow<State> = _state.asStateFlow()

        val picked: StateFlow<List<String>> =
            settings.settings
                .map { it.watchEntries }
                .stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MILLIS), emptyList())

        /** Entries that can hold a code: aliases and passkeys are left out. */
        val entries: StateFlow<List<String>> =
            repository.items
                .map { items ->
                    items.filter { it.aliasOf == null && !PasskeyNames.isPasskeyName(it.name) }.map { it.name }
                }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MILLIS), emptyList())

        init {
            viewModelScope.launch { repository.refresh() }
        }

        fun toggle(name: String) =
            viewModelScope.launch {
                settings.update { current ->
                    val next =
                        if (name in
                            current.watchEntries
                        ) {
                            current.watchEntries - name
                        } else {
                            (current.watchEntries + name).sorted()
                        }
                    current.copy(watchEntries = next)
                }
            }

        /** Sends the picked entries; with none picked, clears the watch. */
        fun send() {
            val first = picked.value.firstOrNull()
            _state.value = State.Sending
            if (first == null) {
                viewModelScope.launch { push(emptyList(), emptyList()) }
            } else {
                unlock(first)
            }
        }

        /** Turns the watch off: forgets the choice and sends an empty list. */
        fun clear() =
            viewModelScope.launch {
                settings.update { it.copy(watchEntries = emptyList()) }
                _state.value = State.Sending
                push(emptyList(), emptyList())
            }

        override fun onUnlocked(passphrase: CharArray?) {
            viewModelScope.launch {
                try {
                    val accounts = mutableListOf<Account>()
                    val skipped = mutableListOf<String>()
                    picked.value.forEach { name ->
                        val account =
                            try {
                                Account.of(name, repository.open(name, passphrase))
                            } catch (_: PgpException) {
                                null
                            }
                        if (account == null) skipped += name else accounts += account
                    }
                    push(accounts, skipped)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    _state.value = State.Failed(e.message ?: "Could not send")
                } finally {
                    passphrase?.fill('\u0000')
                }
            }
        }

        override fun onUnlockFailed(message: String) {
            _state.value = if (message == "Locked") State.Idle else State.Failed(message)
        }

        /** The payload holds every picked secret; it is wiped once sent, whatever happens. */
        private suspend fun push(
            accounts: List<Account>,
            skipped: List<String>,
        ) {
            val payload = AccountsPayload.encode(accounts)
            try {
                val watches = link.send(payload)
                _state.value =
                    if (watches == 0) {
                        State.Failed("No watch with reloj is in reach.")
                    } else {
                        State.Sent(accounts.size, watches, skipped)
                    }
            } catch (e: CancellationException) {
                throw e
            } catch (e: ApiException) {
                _state.value = State.Failed(e.message ?: "Google Play services could not reach the watch.")
            } finally {
                payload.fill(0)
            }
        }

        private companion object {
            const val STOP_TIMEOUT_MILLIS = 5_000L
        }
    }
