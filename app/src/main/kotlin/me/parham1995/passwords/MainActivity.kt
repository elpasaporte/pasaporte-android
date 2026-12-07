package me.parham1995.passwords

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.setValue
import dagger.hilt.android.AndroidEntryPoint
import me.parham1995.passwords.ui.icon.ProvideLucide
import me.parham1995.passwords.ui.theme.PasswordsTheme

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    /** Counts the taps on the watch's notification; each new value opens the watch screen once. */
    private var watchRequests by mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        // No screenshots, no screen recording, a blank card in Recents.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        // A recreated activity has its back stack restored already.
        if (savedInstanceState == null) countWatchRequest(intent)
        setContent {
            PasswordsTheme {
                ProvideLucide { PasswordsNavHost(watchRequests = watchRequests) }
            }
        }
    }

    // singleTop: a tap on the notification reaches the running activity here, with its screens kept.
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        countWatchRequest(intent)
    }

    private fun countWatchRequest(intent: Intent) {
        // Recents relaunches a removed task with its first intent; that is not a new tap.
        val fromHistory = intent.flags and Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY != 0
        if (intent.getBooleanExtra(EXTRA_OPEN_WATCH, false) && !fromHistory) watchRequests++
    }

    companion object {
        /** Set by the watch's notification: open the watch screen to send the codes. */
        const val EXTRA_OPEN_WATCH = "open_watch"
    }
}
