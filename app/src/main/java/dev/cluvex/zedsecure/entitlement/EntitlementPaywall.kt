package dev.cluvex.zedsecure.entitlement

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import dev.cluvex.zedsecure.R
import java.text.DateFormat
import java.util.Date
import java.util.Locale

@Composable
internal fun EntitlementPaywall(
    entitlement: AndroidEntitlement,
    state: AndroidEntitlement.State,
    languageTag: String,
    onDismiss: (() -> Unit)? = null,
) {
    CompositionLocalProvider(LocalLayoutDirection provides (
        if (languageTag.substringBefore('-') == "fa") LayoutDirection.Rtl else LayoutDirection.Ltr
    )) {
        if (onDismiss != null) {
            Dialog(onDismissRequest = onDismiss) {
                EntitlementPanel(entitlement, state, languageTag, renewal = true)
            }
        } else {
            Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
                Box(Modifier.safeDrawingPadding().padding(16.dp), contentAlignment = Alignment.Center) {
                    EntitlementPanel(entitlement, state, languageTag, renewal = false)
                }
            }
        }
    }
}

@Composable
private fun EntitlementPanel(
    entitlement: AndroidEntitlement,
    state: AndroidEntitlement.State,
    languageTag: String,
    renewal: Boolean,
) {
    // Not saveable: keep the one-time code out of saved state and backups.
    var code by remember { mutableStateOf("") }
    Surface(
        modifier = Modifier.widthIn(max = 480.dp).fillMaxWidth(),
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        shape = MaterialTheme.shapes.extraLarge,
    ) {
        Column(
            Modifier.verticalScroll(rememberScrollState()).padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(stringResource(R.string.entitlement_title), style = MaterialTheme.typography.headlineSmall,
                color = MaterialTheme.colorScheme.onSurface)
            Text(stringResource(if (renewal) R.string.entitlement_renew else R.string.entitlement_intro),
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            state.serverExpirySeconds?.takeIf { renewal && it in 1..(Long.MAX_VALUE / 1000) }?.let { seconds ->
                val expiry = remember(seconds, languageTag) {
                    DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT, Locale.forLanguageTag(languageTag))
                        .format(Date(seconds * 1000))
                }
                Text(stringResource(R.string.entitlement_active_until, expiry), style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.primary)
            }
            val notice = when {
                state.busy -> R.string.entitlement_busy
                state.notice == AndroidEntitlement.Notice.Unavailable -> R.string.entitlement_unavailable
                state.notice == AndroidEntitlement.Notice.TrialUsed -> R.string.entitlement_trial_used
                state.notice == AndroidEntitlement.Notice.CodeRejected -> R.string.entitlement_code_rejected
                else -> null
            }
            if (notice != null) {
                Text(
                    stringResource(notice),
                    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (state.busy) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error,
                )
            }
            OutlinedTextField(
                value = code,
                onValueChange = { code = it.trim().take(64) },
                modifier = Modifier.fillMaxWidth(),
                enabled = !state.busy,
                label = { Text(stringResource(R.string.entitlement_code)) },
                singleLine = true,
                textStyle = MaterialTheme.typography.bodyLarge.copy(textDirection = TextDirection.Ltr),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done, autoCorrectEnabled = false),
            )
            Button(
                onClick = { entitlement.redeem(code); code = "" },
                enabled = !state.busy && code.isNotEmpty(),
                modifier = Modifier.fillMaxWidth(),
            ) { Text(stringResource(R.string.entitlement_redeem)) }
            TextButton(onClick = { entitlement.refresh() }, enabled = !state.busy, modifier = Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.entitlement_retry))
            }
        }
    }
}
