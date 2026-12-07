package me.parham1995.passwords.credman

import android.app.Activity
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.platform.LocalContext
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import androidx.credentials.provider.PendingIntentHandler
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dagger.hilt.android.AndroidEntryPoint
import me.parham1995.passwords.ui.theme.PasswordsTheme
import me.parham1995.passwords.unlock.UnlockPrompts
import me.parham1995.passwords.unlock.verifyUser

/**
 * What the system opens when a passkey is chosen in its sign-in sheet, or
 * when this app is chosen to save a new one: unlock, verify the user, sign or
 * make the passkey, answer and close.
 */
@AndroidEntryPoint
class PasskeyActivity : ComponentActivity() {
    private val viewModel: PasskeyViewModel by viewModels()

    private val creating get() = intent.getStringExtra(EXTRA_MODE) == MODE_CREATE

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        start()
        setContent {
            PasswordsTheme {
                val outcome by viewModel.outcome.collectAsStateWithLifecycle()
                val confirm by viewModel.confirm.collectAsStateWithLifecycle()
                val verifying by viewModel.verifying.collectAsStateWithLifecycle()
                val context = LocalContext.current
                LaunchedEffect(outcome) { outcome?.let(::finishWith) }
                UnlockPrompts(viewModel)
                confirm?.let { ConfirmDialog(it) }
                if (verifying) {
                    LaunchedEffect(Unit) {
                        viewModel.onVerified(verifyUser(context, "Use passkey", "Confirm it is you"))
                    }
                }
            }
        }
    }

    /** Hands the request to the view model; a rotated activity finds it already started. */
    private fun start() {
        val callers = Callers(this)
        if (creating) {
            val provider = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
            val request = provider?.callingRequest as? CreatePublicKeyCredentialRequest
            if (provider == null || request == null) {
                viewModel.cancel()
                return
            }
            runCatching { callers.passkeyCaller(provider.callingAppInfo, request.clientDataHash) }
                .onSuccess { viewModel.create(request.requestJson, it) }
                .onFailure { viewModel.cancel() }
        } else {
            val provider = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
            val option = provider?.credentialOptions?.filterIsInstance<GetPublicKeyCredentialOption>()?.firstOrNull()
            val name = intent.getStringExtra(EXTRA_NAME)
            if (provider == null || option == null || name == null) {
                viewModel.cancel()
                return
            }
            runCatching { callers.passkeyCaller(provider.callingAppInfo, option.clientDataHash) }
                .onSuccess { viewModel.get(name, option.requestJson, it) }
                .onFailure { viewModel.cancel() }
        }
    }

    @Composable
    private fun ConfirmDialog(confirm: PasskeyViewModel.Confirm) {
        AlertDialog(
            onDismissRequest = viewModel::cancel,
            icon = { Icon(Icons.Default.Lock, null) },
            title = { Text("Create a passkey for ${confirm.rpId}?") },
            text = {
                val who = confirm.app?.let { "\n\nAsked by the app $it, not by a browser." }.orEmpty()
                Text("Account: ${confirm.account}\nSaved in ${confirm.destination} and synced with git.$who")
            },
            confirmButton = { TextButton(onClick = viewModel::confirmCreate) { Text("Create") } },
            dismissButton = { TextButton(onClick = viewModel::cancel) { Text("Cancel") } },
        )
    }

    private fun finishWith(outcome: PasskeyViewModel.Outcome) {
        val result = Intent()
        when (outcome) {
            is PasskeyViewModel.Outcome.Signed ->
                PendingIntentHandler.setGetCredentialResponse(
                    result,
                    GetCredentialResponse(PublicKeyCredential(outcome.json)),
                )
            is PasskeyViewModel.Outcome.Registered ->
                PendingIntentHandler.setCreateCredentialResponse(
                    result,
                    CreatePublicKeyCredentialResponse(outcome.json),
                )
            is PasskeyViewModel.Outcome.Failed ->
                if (creating) {
                    val error =
                        if (outcome.excluded) {
                            CreatePublicKeyCredentialDomException(InvalidStateError(), outcome.message)
                        } else {
                            CreateCredentialUnknownException(outcome.message)
                        }
                    PendingIntentHandler.setCreateCredentialException(result, error)
                } else {
                    PendingIntentHandler.setGetCredentialException(
                        result,
                        GetPublicKeyCredentialDomException(NotAllowedError(), outcome.message),
                    )
                }
            PasskeyViewModel.Outcome.Cancelled ->
                if (creating) {
                    PendingIntentHandler.setCreateCredentialException(result, CreateCredentialCancellationException())
                } else {
                    PendingIntentHandler.setGetCredentialException(result, GetCredentialCancellationException())
                }
        }
        setResult(Activity.RESULT_OK, result)
        finish()
    }

    companion object {
        private const val EXTRA_MODE = "mode"
        private const val EXTRA_NAME = "name"
        private const val MODE_GET = "get"
        private const val MODE_CREATE = "create"

        /** Signs in with a passkey from the entry [name]. */
        fun get(
            context: Context,
            name: String,
        ): PendingIntent =
            PasswordsCredentialService.pending(
                context,
                Intent(context, PasskeyActivity::class.java).putExtra(EXTRA_MODE, MODE_GET).putExtra(EXTRA_NAME, name),
                "passkey:$name",
            )

        /** Makes a passkey for the request the system writes into the intent. */
        fun create(context: Context): PendingIntent =
            PasswordsCredentialService.pending(
                context,
                Intent(context, PasskeyActivity::class.java).putExtra(EXTRA_MODE, MODE_CREATE),
                "passkey-create",
            )
    }
}
