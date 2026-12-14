package me.parham1995.passwords.ui

import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import me.parham1995.passwords.store.PassphraseGenerator
import kotlin.math.roundToInt

/** What Generate makes: a random password, or a diceware passphrase from the EFF list. */
@Composable
fun GeneratorChoice(
    passphrase: Boolean,
    onChoose: (passphrase: Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    SingleChoiceSegmentedButtonRow(modifier = modifier) {
        listOf(false to "Password", true to "Passphrase").forEachIndexed { index, (value, label) ->
            SegmentedButton(
                selected = passphrase == value,
                onClick = { onChoose(value) },
                shape = SegmentedButtonDefaults.itemShape(index = index, count = 2),
                label = { Text(label) },
            )
        }
    }
}

/** "6 words, about 78 bits": the strength of a passphrase of [words] words. */
fun passphraseStrength(words: Int): String =
    "$words words, about ${PassphraseGenerator.entropyBits(words).roundToInt()} bits"
