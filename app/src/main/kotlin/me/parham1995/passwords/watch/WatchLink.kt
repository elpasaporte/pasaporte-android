package me.parham1995.passwords.watch

import android.content.Context
import com.google.android.gms.wearable.CapabilityClient
import com.google.android.gms.wearable.Wearable
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CancellationException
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
         * Sends [payload] to the nearby watches that run reloj and returns
         * the number it reached; zero when none is nearby. A watch that is
         * not nearby is left out on purpose: the Data Layer would reach it
         * through Google's cloud, and the payload holds TOTP secrets. A
         * message is not stored by the Data Layer, unlike a data item. Each
         * watch is tried even when one fails; the first failure is thrown.
         */
        suspend fun send(payload: ByteArray): Int {
            val nodes =
                Wearable
                    .getCapabilityClient(context)
                    .getCapability(Protocol.WATCH_CAPABILITY, CapabilityClient.FILTER_REACHABLE)
                    .await()
                    .nodes
            val targets = nodes.filter { it.isNearby }
            val messages = Wearable.getMessageClient(context)
            val failures =
                targets.mapNotNull { node ->
                    runCatching { messages.sendMessage(node.id, Protocol.ACCOUNTS_PATH, payload).await() }
                        .exceptionOrNull()
                        ?.also { if (it is CancellationException) throw it }
                }
            failures.firstOrNull()?.let { throw it }
            return targets.size
        }
    }
