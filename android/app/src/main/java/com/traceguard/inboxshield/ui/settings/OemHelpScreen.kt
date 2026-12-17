package com.traceguard.inboxshield.ui.settings

import android.content.Intent
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.traceguard.inboxshield.ui.theme.ShieldColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OemHelpScreen(onBack: () -> Unit) {
    val context = LocalContext.current

    Scaffold(
        containerColor = ShieldColors.SurfaceWarm,
        topBar = {
            TopAppBar(
                title = { Text("Battery & Background Help", style = MaterialTheme.typography.titleMedium) },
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
            Text(
                text = "Some Android manufacturers aggressively stop background listeners. Follow the steps for your device to keep notification and SMS scanning active.",
                style = MaterialTheme.typography.bodyMedium,
                color = ShieldColors.InkSecondary
            )

            Button(
                onClick = {
                    context.startActivity(
                        Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    )
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Open Battery Optimization Settings")
            }

            OemCard(
                vendor = "Samsung (One UI)",
                steps = "Settings -> Apps -> Inbox Shield -> Battery -> Unrestricted. Also remove Inbox Shield from Sleeping Apps in Device Care."
            )
            OemCard(
                vendor = "Xiaomi / Redmi / Poco (MIUI / HyperOS)",
                steps = "Settings -> Apps -> Manage apps -> Inbox Shield -> enable Autostart, and set Battery saver to No restrictions."
            )
            OemCard(
                vendor = "Oppo / Realme / OnePlus (ColorOS / OxygenOS)",
                steps = "App Info -> Battery usage -> enable Allow background activity and Allow auto-launch."
            )
        }
    }
}

@Composable
private fun OemCard(vendor: String, steps: String) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = ShieldColors.SurfaceCard,
        border = BorderStroke(1.dp, ShieldColors.Hairline),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(vendor, style = MaterialTheme.typography.titleMedium)
            Spacer(modifier = Modifier.height(4.dp))
            Text(steps, style = MaterialTheme.typography.bodySmall, color = ShieldColors.InkSecondary)
        }
    }
}
