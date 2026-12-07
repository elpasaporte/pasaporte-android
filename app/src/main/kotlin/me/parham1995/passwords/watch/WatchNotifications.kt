package me.parham1995.passwords.watch

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import dagger.hilt.android.qualifiers.ApplicationContext
import me.parham1995.passwords.MainActivity
import me.parham1995.passwords.R
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Asks the user to send the watch its codes. Nothing is decrypted without
 * them: a tap opens the watch screen, which unlocks and sends.
 */
@Singleton
class WatchNotifications
    @Inject
    constructor(
        @ApplicationContext private val context: Context,
    ) {
        enum class Reason(
            val title: Int,
        ) {
            /** The watch sent `/reloj/v1/request`. */
            REQUESTED(R.string.watch_requested),

            /** A picked entry was edited, renamed or deleted on the phone. */
            CHANGED(R.string.watch_changed),
        }

        /** Does nothing when notifications are not allowed; the user can still send from Settings. */
        fun ask(reason: Reason) {
            if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            ) {
                return
            }
            val manager = NotificationManagerCompat.from(context)
            manager.createNotificationChannel(
                NotificationChannel(
                    CHANNEL,
                    context.getString(R.string.watch_channel),
                    NotificationManager.IMPORTANCE_DEFAULT,
                ),
            )
            val open =
                PendingIntent.getActivity(
                    context,
                    0,
                    Intent(context, MainActivity::class.java)
                        .putExtra(MainActivity.EXTRA_OPEN_WATCH, true)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP),
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            val notification =
                NotificationCompat
                    .Builder(context, CHANNEL)
                    .setSmallIcon(R.drawable.ic_autofill_key)
                    .setContentTitle(context.getString(reason.title))
                    .setContentText(context.getString(R.string.watch_send_hint))
                    .setContentIntent(open)
                    .setAutoCancel(true)
                    .build()
            manager.notify(NOTIFICATION_ID, notification)
        }

        private companion object {
            const val CHANNEL = "watch"
            const val NOTIFICATION_ID = 1
        }
    }
