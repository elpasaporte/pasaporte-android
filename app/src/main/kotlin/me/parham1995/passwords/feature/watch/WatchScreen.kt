package me.parham1995.passwords.feature.watch

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.hilt.lifecycle.viewmodel.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import me.parham1995.passwords.store.Search
import me.parham1995.passwords.unlock.UnlockPrompts

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun WatchScreen(
    onBack: () -> Unit,
    viewModel: WatchViewModel = hiltViewModel(),
) {
    val state by viewModel.state.collectAsStateWithLifecycle()
    val picked by viewModel.picked.collectAsStateWithLifecycle()
    val entries by viewModel.entries.collectAsStateWithLifecycle()
    var query by remember { mutableStateOf("") }
    UnlockPrompts(viewModel)

    // The watch's requests and changed entries arrive as notifications; ask once something is picked.
    val context = LocalContext.current
    val askNotifications =
        rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
    LaunchedEffect(picked.isNotEmpty()) {
        if (picked.isNotEmpty() &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            askNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Watch") },
                navigationIcon = { IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
            )
        },
    ) { padding ->
        Column(
            Modifier.padding(padding).fillMaxSize().padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                "Pick the one-time codes to show on the watch (reloj). Only their otpauth:// URIs are sent, " +
                    "and only when you send; the phone keeps just the names.",
                style = MaterialTheme.typography.bodyMedium,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = viewModel::send, enabled = state != WatchViewModel.State.Sending) {
                    Text(if (picked.isEmpty()) "Clear the watch" else "Send ${picked.size} to watch")
                }
                OutlinedButton(
                    onClick = { viewModel.clear() },
                    enabled = picked.isNotEmpty() && state != WatchViewModel.State.Sending,
                ) { Text("Turn off") }
            }
            Status(state)
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                label = { Text("Search") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            LazyColumn(Modifier.fillMaxWidth()) {
                items(Search.rank(query, entries) { it }, key = { it }) { name ->
                    ListItem(
                        leadingContent = { Checkbox(checked = name in picked, onCheckedChange = null) },
                        modifier = Modifier.clickable { viewModel.toggle(name) },
                    ) { Text(name) }
                }
            }
        }
    }
}

@Composable
private fun Status(state: WatchViewModel.State) {
    when (state) {
        WatchViewModel.State.Idle -> Unit
        WatchViewModel.State.Sending -> LinearProgressIndicator(Modifier.fillMaxWidth())
        is WatchViewModel.State.Failed -> Text(state.message, color = MaterialTheme.colorScheme.error)
        is WatchViewModel.State.Sent ->
            Column {
                Text(
                    "Sent ${state.accounts} code${if (state.accounts == 1) "" else "s"} to " +
                        "${state.watches} watch${if (state.watches == 1) "" else "es"}.",
                )
                LeftOut("Left out, no TOTP URI the watch can use", state.noCode)
                LeftOut("Left out, the key could not decrypt them", state.locked)
                LeftOut("Unpicked, they no longer exist in the store", state.gone)
            }
    }
}

@Composable
private fun LeftOut(
    reason: String,
    names: List<String>,
) {
    if (names.isEmpty()) return
    Text(
        "$reason: ${names.joinToString()}",
        color = MaterialTheme.colorScheme.error,
        style = MaterialTheme.typography.bodySmall,
    )
}
