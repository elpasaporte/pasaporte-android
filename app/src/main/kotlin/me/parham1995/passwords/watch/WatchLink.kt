package me.parham1995.passwords.watch

import android.content.Context
import com.google.android.gms.wearable.CapabilityClient
import com.google.android.gms.wearable.Wearable
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.tasks.await
import me.parham1995.passwords.store.reloj.Protocol
import javax.inject.Inject
import javax.inject.Singleton

/** The phone's end of the Wearable Data Layer to reloj, the watch app. */
@Singleton
class WatchLink
    @Inject
    constructor(
        @ApplicationContext private val context: Context,
    ) {
        /**
         * Sends [payload] to the watches that run reloj and the number it
         * reached; zero when none is reachable. Nearby watches only when there
         * is one: a watch that is not nearby is reached through Google's
         * cloud. A message is not stored by the Data Layer, unlike a data item.
         */
        suspend fun send(payload: ByteArray): Int {
            val nodes =
                Wearable
                    .getCapabilityClient(context)
                    .getCapability(Protocol.WATCH_CAPABILITY, CapabilityClient.FILTER_REACHABLE)
                    .await()
                    .nodes
            val targets = nodes.filter { it.isNearby }.ifEmpty { nodes }
            val messages = Wearable.getMessageClient(context)
            targets.forEach { messages.sendMessage(it.id, Protocol.ACCOUNTS_PATH, payload).await() }
            return targets.size
        }
    }
