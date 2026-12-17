package me.parham1995.passwords.feature.settings

import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import kotlinx.coroutines.launch
import me.parham1995.passwords.unlock.authenticate

/**
 * Makes this phone's age identity and shows its recipient. The identity is
 * sealed by a fingerprint key and never leaves the phone; the recipient is
 * what a desktop adds to the store's `.age-recipients`.
 */
@Composable
fun AgeIdentitySection(viewModel: SettingsViewModel) {
    val recipient by viewModel.ageRecipient.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var confirmReplace by remember { mutableStateOf(false) }

    val make: () -> Unit = {
        scope.launch {
            val cipher = viewModel.ageSealingCipher() ?: return@launch
            authenticate(context, "Make age identity", "Touch the sensor to seal it on this phone", cipher)
                ?.let(viewModel::makeAgeIdentity)
        }
    }

    Text(
        "For a gopass age store (gopass init --crypto age). " +
            "Entries open with an identity made on this phone and sealed by your fingerprint. " +
            "Enrolling a new fingerprint destroys it; then make a new one and replace its recipient in the store.",
        style = MaterialTheme.typography.bodySmall,
    )
    val current = recipient
    if (current == null) {
        OutlinedButton(onClick = make) { Text("Make identity") }
    } else {
        SelectionContainer {
            Text(current, fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodySmall)
        }
        TextButton(onClick = { confirmReplace = true }) { Text("Replace identity") }
    }

    if (confirmReplace) {
        AlertDialog(
            onDismissRequest = { confirmReplace = false },
            title = { Text("Replace the age identity?") },
            text = {
                Text(
                    "The old identity is destroyed. Until a desktop re-encrypts the store for the new " +
                        "recipient, this phone cannot open any entry.",
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    confirmReplace = false
                    make()
                }) { Text("Replace") }
            },
            dismissButton = { TextButton(onClick = { confirmReplace = false }) { Text("Cancel") } },
        )
    }
}
