package com.traceguard.inboxshield.ui.settings

import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.traceguard.inboxshield.capture.GmailAuthHelper
import com.traceguard.inboxshield.ui.theme.ShieldColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    onOpenOemHelp: () -> Unit,
    onOpenPrivacyPolicy: () -> Unit,
    viewModel: SettingsViewModel = hiltViewModel()
) {
    val state by viewModel.settings.collectAsStateWithLifecycle()
    val gmailStatus by viewModel.gmailStatus.collectAsStateWithLifecycle()
    val gmailSyncing by viewModel.gmailSyncing.collectAsStateWithLifecycle()
    val context = LocalContext.current

    var gmailEmail by remember { mutableStateOf(GmailAuthHelper.connectedEmail(context)) }
    val gmailSignInLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        GmailAuthHelper.parseSignInResult(result.data)
            .onSuccess { email ->
                gmailEmail = email
                viewModel.onGmailConnected(context)
            }
            .onFailure { err ->
                viewModel.setGmailError(err.message ?: "Google Sign-In failed.")
            }
    }

    var urlDraft by remember(state.serverBaseUrl) { mutableStateOf(state.serverBaseUrl) }
    var keyDraft by remember(state.serverApiKey) { mutableStateOf(state.serverApiKey) }
    var pinDraft by remember(state.serverCertPin) { mutableStateOf(state.serverCertPin) }
    var ignoreAppDraft by remember { mutableStateOf("") }
    var confirmWipe by remember { mutableStateOf(false) }

    Scaffold(
        containerColor = ShieldColors.SurfaceWarm,
        topBar = {
            TopAppBar(title = { Text("Rules & Settings", style = MaterialTheme.typography.titleMedium) })
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            SettingsCard(title = "Gmail Read-Only Sync") {
                Text(
                    text = gmailEmail?.let { "Connected: $it" } ?: "Not connected",
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    text = "Uses Google Sign-In (gmail.readonly) to check incoming emails every 15 minutes or on demand.",
                    style = MaterialTheme.typography.bodySmall,
                    color = ShieldColors.InkMuted
                )
                if (!gmailStatus.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(gmailStatus.orEmpty(), style = MaterialTheme.typography.bodySmall, color = ShieldColors.InkSecondary)
                }
                Spacer(modifier = Modifier.height(8.dp))
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (gmailEmail == null) {
                        Button(
                            onClick = { gmailSignInLauncher.launch(GmailAuthHelper.buildSignInClient(context).signInIntent) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Connect Gmail (Read-Only)")
                        }
                    } else {
                        Button(
                            onClick = viewModel::syncGmailNow,
                            enabled = !gmailSyncing,
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(if (gmailSyncing) "Syncing..." else "Sync Gmail Now")
                        }
                        OutlinedButton(
                            onClick = {
                                viewModel.disconnectGmail(context)
                                gmailEmail = null
                            }
                        ) {
                            Text("Disconnect")
                        }
                    }
                }
            }

            SettingsCard(title = "Scanning Mode") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = if (state.scanWithServer) "Scan with server (HTTPS)" else "Scan on device only",
                            style = MaterialTheme.typography.bodyMedium
                        )
                        Text(
                            text = "Raw messages stay on device unless server scan is enabled.",
                            style = MaterialTheme.typography.bodySmall,
                            color = ShieldColors.InkMuted
                        )
                    }
                    Switch(
                        checked = state.scanWithServer,
                        onCheckedChange = viewModel::setScanWithServer
                    )
                }
                if (state.scanWithServer) {
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = urlDraft,
                        onValueChange = { urlDraft = it },
                        label = { Text("Backend HTTPS URL") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    OutlinedTextField(
                        value = keyDraft,
                        onValueChange = { keyDraft = it },
                        label = { Text("X-API-Key") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    OutlinedTextField(
                        value = pinDraft,
                        onValueChange = { pinDraft = it },
                        label = { Text("SHA-256 Cert Pin (optional, sha256/...)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedButton(onClick = { viewModel.saveServerConfig(urlDraft, keyDraft, pinDraft) }) {
                        Text("Save Server Config")
                    }
                }
            }

            SettingsCard(title = "Data Retention & Quiet Hours") {
                Text("Keep messages for:", style = MaterialTheme.typography.bodySmall, color = ShieldColors.InkSecondary)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    listOf(7, 30, 90).forEach { days ->
                        FilterChip(
                            selected = state.retentionDays == days,
                            onClick = { viewModel.setRetentionDays(days) },
                            label = { Text("$days days") }
                        )
                    }
                }
                OutlinedButton(onClick = viewModel::pruneOldMessages) {
                    Text("Prune Older Messages Now")
                }
                Spacer(modifier = Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("Quiet hours (22:00 to 07:00)", style = MaterialTheme.typography.bodyMedium)
                    Switch(checked = state.quietHoursEnabled, onCheckedChange = viewModel::setQuietHours)
                }
            }

            SettingsCard(title = "Ignored Apps") {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = ignoreAppDraft,
                        onValueChange = { ignoreAppDraft = it },
                        label = { Text("App name or package") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    OutlinedButton(onClick = {
                        viewModel.toggleIgnoredApp(ignoreAppDraft)
                        ignoreAppDraft = ""
                    }) {
                        Text("Add")
                    }
                }
                if (state.ignoredApps.isNotEmpty()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    state.ignoredApps.sorted().forEach { app ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(app, style = MaterialTheme.typography.bodySmall)
                            TextButton(onClick = { viewModel.toggleIgnoredApp(app) }) {
                                Text("Remove")
                            }
                        }
                    }
                }
            }

            SettingsCard(title = "Help, Privacy & Data") {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onOpenOemHelp, modifier = Modifier.weight(1f)) {
                        Text("Battery / OEM Help")
                    }
                    OutlinedButton(onClick = onOpenPrivacyPolicy, modifier = Modifier.weight(1f)) {
                        Text("Privacy Policy")
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(
                    onClick = {
                        viewModel.exportJson { json ->
                            val share = Intent(Intent.ACTION_SEND).apply {
                                type = "application/json"
                                putExtra(Intent.EXTRA_TEXT, json)
                            }
                            context.startActivity(Intent.createChooser(share, "Export Inbox Shield Data"))
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Export All Messages (JSON)")
                }
                Spacer(modifier = Modifier.height(8.dp))
                Button(
                    onClick = { confirmWipe = true },
                    colors = ButtonDefaults.buttonColors(containerColor = ShieldColors.BlockedFg),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Delete Everything")
                }
            }
        }
    }

    if (confirmWipe) {
        AlertDialog(
            onDismissRequest = { confirmWipe = false },
            title = { Text("Delete all local data?") },
            text = { Text("This permanently deletes all scanned messages and resets all settings.") },
            confirmButton = {
                Button(
                    onClick = {
                        viewModel.deleteEverything()
                        confirmWipe = false
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = ShieldColors.BlockedFg)
                ) {
                    Text("Delete Everything")
                }
            },
            dismissButton = {
                TextButton(onClick = { confirmWipe = false }) {
                    Text("Cancel")
                }
            }
        )
    }
}

@Composable
private fun SettingsCard(title: String, content: @Composable () -> Unit) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = ShieldColors.SurfaceCard,
        border = BorderStroke(1.dp, ShieldColors.Hairline),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Spacer(modifier = Modifier.height(8.dp))
            content()
        }
    }
}
