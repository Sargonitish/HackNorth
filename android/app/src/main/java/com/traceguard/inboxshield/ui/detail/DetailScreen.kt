package com.traceguard.inboxshield.ui.detail

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.traceguard.inboxshield.ui.feed.RiskChip
import com.traceguard.inboxshield.ui.theme.ShieldColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DetailScreen(
    onBack: () -> Unit,
    viewModel: DetailViewModel = hiltViewModel()
) {
    val msg by viewModel.message.collectAsStateWithLifecycle()

    Scaffold(
        containerColor = ShieldColors.SurfaceWarm,
        topBar = {
            TopAppBar(
                title = { Text("Message Inspection", style = MaterialTheme.typography.titleMedium) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
            )
        }
    ) { padding ->
        val current = msg
        if (current == null) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(padding),
                contentAlignment = Alignment.Center
            ) {
                Text("Message not found.", style = MaterialTheme.typography.bodyMedium)
            }
            return@Scaffold
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ShieldColors.SurfaceCard,
                border = BorderStroke(1.dp, ShieldColors.Hairline),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        RiskChip(verdict = current.verdict)
                        Text(
                            text = "Risk score: ${current.score}/100",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(current.sender, style = MaterialTheme.typography.titleMedium)
                    Text(
                        text = "${current.source.name} via ${current.app} | ${formatFullTime(current.timestampMillis)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = ShieldColors.InkMuted
                    )
                    if (current.title.isNotBlank()) {
                        Spacer(modifier = Modifier.height(10.dp))
                        Text(current.title, style = MaterialTheme.typography.titleMedium)
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(current.body, style = MaterialTheme.typography.bodyMedium)
                }
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ShieldColors.SurfaceCard,
                border = BorderStroke(1.dp, ShieldColors.Hairline),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Text("Detection Reasons", style = MaterialTheme.typography.titleMedium)
                    current.reasons.forEach { reason ->
                        Text("- $reason", style = MaterialTheme.typography.bodyMedium)
                    }
                    if (current.matchedRules.isNotEmpty()) {
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "Rules: ${current.matchedRules.joinToString(", ")}",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace
                        )
                    }
                }
            }

            if (current.extractedUrls.isNotEmpty()) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = ShieldColors.SurfaceCard,
                    border = BorderStroke(1.dp, ShieldColors.Hairline),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text("Extracted Links (read-only)", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "Links are shown as plain text and are never opened automatically.",
                            style = MaterialTheme.typography.bodySmall,
                            color = ShieldColors.InkMuted
                        )
                        current.extractedUrls.forEach { url ->
                            Text(
                                text = url,
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = viewModel::markSafe,
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Mark safe")
                }
                OutlinedButton(
                    onClick = viewModel::report,
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Report")
                }
                Button(
                    onClick = { viewModel.delete(onBack) },
                    colors = ButtonDefaults.buttonColors(containerColor = ShieldColors.BlockedFg),
                    modifier = Modifier.weight(1f)
                ) {
                    Text("Delete")
                }
            }
        }
    }
}

private fun formatFullTime(millis: Long): String =
    SimpleDateFormat("dd MMM yyyy, HH:mm", Locale.getDefault()).format(Date(millis))
