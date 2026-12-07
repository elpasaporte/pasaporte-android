package me.parham1995.passwords

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.ViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.toRoute
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.serialization.Serializable
import me.parham1995.passwords.data.SettingsStore
import me.parham1995.passwords.feature.create.CreateScreen
import me.parham1995.passwords.feature.edit.EditScreen
import me.parham1995.passwords.feature.entry.EntryScreen
import me.parham1995.passwords.feature.health.HealthScreen
import me.parham1995.passwords.feature.history.HistoryScreen
import me.parham1995.passwords.feature.list.ListScreen
import me.parham1995.passwords.feature.recipients.RecipientsScreen
import me.parham1995.passwords.feature.settings.SettingsScreen
import me.parham1995.passwords.feature.setup.SetupScreen
import me.parham1995.passwords.feature.watch.WatchScreen
import javax.inject.Inject

@Serializable
object Setup

@Serializable
object Entries

@Serializable
data class Entry(
    val name: String,
)

/** [name] null creates a new entry; [folder] pre-fills where it goes. */
@Serializable
data class Edit(
    val name: String? = null,
    val folder: String = "",
)

/** The new-entry flow: a `gopass create` template, or [Edit]'s plain form in [folder]. */
@Serializable
data class Create(
    val folder: String = "",
)

@Serializable
object Preferences

@Serializable
object Health

@Serializable
object Recipients

@Serializable
object Watch

@Serializable
data class History(
    val name: String,
)

@HiltViewModel
class StartViewModel
    @Inject
    constructor(
        settings: SettingsStore,
    ) : ViewModel() {
        val configured =
            settings.settings
                .map { it.isConfigured }
                .stateIn(viewModelScope, SharingStarted.Eagerly, null)
    }

@Composable
fun PasswordsNavHost(openWatch: Boolean = false) {
    val start: StartViewModel = hiltViewModel()
    val configured by start.configured.collectAsStateWithLifecycle()
    // Wait for settings, so a configured app never flashes the setup screen.
    val ready = configured ?: return
    // Decided once. Setup saves the settings before it clones, and a start
    // destination that followed them would swap the graph out from under the
    // setup screen mid-clone -- cancelling it and leaving an empty list.
    val startDestination: Any = remember { if (ready) Entries else Setup }
    val nav = rememberNavController()
    // Once per notification tap: a recreated activity has the same intent but its back stack restored.
    var watchOpened by rememberSaveable { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        if (openWatch && ready && !watchOpened) {
            watchOpened = true
            nav.navigate(Watch)
        }
    }
    NavHost(navController = nav, startDestination = startDestination) {
        composable<Setup> {
            SetupScreen(onDone = { nav.navigate(Entries) { popUpTo(Setup) { inclusive = true } } })
        }
        composable<Entries> {
            ListScreen(
                onOpen = { nav.navigate(Entry(it)) },
                onAdd = { folder -> nav.navigate(Create(folder = folder)) },
                onSettings = { nav.navigate(Preferences) },
            )
        }
        composable<Entry> { back ->
            val route = back.toRoute<Entry>()
            EntryScreen(
                name = route.name,
                onBack = { nav.popBackStack() },
                onEdit = { nav.navigate(Edit(name = route.name)) },
                onOpen = { nav.navigate(Entry(it)) },
                onHistory = { nav.navigate(History(route.name)) },
            )
        }
        composable<Create> { back ->
            val route = back.toRoute<Create>()
            CreateScreen(
                onBack = { nav.popBackStack() },
                onBlank = { nav.navigate(Edit(folder = route.folder)) { popUpTo<Create> { inclusive = true } } },
                onDone = { saved -> nav.navigate(Entry(saved)) { popUpTo<Create> { inclusive = true } } },
            )
        }
        composable<Edit> { back ->
            val route = back.toRoute<Edit>()
            EditScreen(
                name = route.name,
                folder = route.folder,
                onDone = { saved ->
                    nav.popBackStack()
                    if (route.name == null && saved != null) nav.navigate(Entry(saved))
                },
                onDeleted = { nav.popBackStack(Entries, inclusive = false) },
            )
        }
        composable<Recipients> {
            RecipientsScreen(onBack = { nav.popBackStack() })
        }
        composable<Health> {
            HealthScreen(onBack = { nav.popBackStack() }, onOpen = { nav.navigate(Entry(it)) })
        }
        composable<History> { back ->
            HistoryScreen(name = back.toRoute<History>().name, onBack = { nav.popBackStack() })
        }
        composable<Watch> {
            WatchScreen(onBack = { nav.popBackStack() })
        }
        composable<Preferences> {
            SettingsScreen(
                onBack = { nav.popBackStack() },
                onHealth = { nav.navigate(Health) },
                onRecipients = { nav.navigate(Recipients) },
                onWatch = { nav.navigate(Watch) },
                onReset = { nav.navigate(Setup) { popUpTo(0) } },
            )
        }
    }
}
