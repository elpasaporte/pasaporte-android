package me.parham1995.passwords.watch

import me.parham1995.passwords.data.SettingsStore
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Keeps the entries picked for the watch in step with edits on the phone, and
 * asks the user to send again when what the watch shows is out of date.
 */
@Singleton
class WatchSelection
    @Inject
    constructor(
        private val settings: SettingsStore,
        private val notifications: WatchNotifications,
    ) {
        /** [name] was saved, moved from [previousName] when that differs; [otpChanged] when its URI did. */
        suspend fun saved(
            name: String,
            previousName: String?,
            otpChanged: Boolean,
        ) {
            val picked = settings.current().watchEntries
            val moved = previousName != null && previousName != name && previousName in picked
            if (moved) {
                settings.update { current ->
                    current.copy(
                        watchEntries = current.watchEntries.map { if (it == previousName) name else it }.distinct(),
                    )
                }
            }
            if (moved || (otpChanged && name in picked)) notifications.ask(WatchNotifications.Reason.CHANGED)
        }

        suspend fun deleted(name: String) {
            if (name !in settings.current().watchEntries) return
            settings.update { it.copy(watchEntries = it.watchEntries - name) }
            notifications.ask(WatchNotifications.Reason.CHANGED)
        }
    }
