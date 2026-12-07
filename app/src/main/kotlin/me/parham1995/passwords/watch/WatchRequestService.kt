package me.parham1995.passwords.watch

import com.google.android.gms.wearable.MessageEvent
import com.google.android.gms.wearable.WearableListenerService
import dagger.hilt.android.AndroidEntryPoint
import me.parham1995.passwords.store.reloj.Protocol
import javax.inject.Inject

/**
 * Hears reloj's "Ask phone" button. Google Play services starts it for the
 * manifest's path, and only from an app with this app's id and signing key.
 * It never decrypts: the user is asked, and sends from the watch screen.
 */
@AndroidEntryPoint
class WatchRequestService : WearableListenerService() {
    @Inject
    lateinit var notifications: WatchNotifications

    override fun onMessageReceived(messageEvent: MessageEvent) {
        if (messageEvent.path == Protocol.REQUEST_PATH) notifications.ask(WatchNotifications.Reason.REQUESTED)
    }
}
