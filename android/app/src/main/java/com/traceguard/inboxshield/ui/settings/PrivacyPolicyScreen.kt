package com.traceguard.inboxshield.ui.settings

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.traceguard.inboxshield.ui.theme.ShieldColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PrivacyPolicyScreen(onBack: () -> Unit) {
    Scaffold(
        containerColor = ShieldColors.SurfaceWarm,
        topBar = {
            TopAppBar(
                title = { Text("Privacy Policy", style = MaterialTheme.typography.titleMedium) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
            )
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
            PolicyBlock(
                title = "Offline-First Processing",
                body = "All incoming SMS, notifications, and emails are normalized and scored on your device first. Raw message content stays inside an encrypted local SQLCipher database protected by Android Keystore."
            )
            PolicyBlock(
                title = "Opt-In Server Scanning",
                body = "Messages are only sent to the TraceGuard /v1/scan backend when you explicitly enable 'Scan with server' in Settings. All server communication requires HTTPS TLS."
            )
            PolicyBlock(
                title = "Zero Analytics and Read-Only",
                body = "Inbox Shield contains no analytics SDKs, never logs message bodies, never renders HTML, never auto-opens links, and never auto-replies to messages."
            )
            PolicyBlock(
                title = "Full Data Control",
                body = "You can configure automatic retention (7, 30, or 90 days), export your local feed as JSON, or permanently wipe all stored messages and settings using 'Delete everything'."
            )
        }
    }
}

@Composable
private fun PolicyBlock(title: String, body: String) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = ShieldColors.SurfaceCard,
        border = BorderStroke(1.dp, ShieldColors.Hairline),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(body, style = MaterialTheme.typography.bodySmall, color = ShieldColors.InkSecondary)
        }
    }
}
