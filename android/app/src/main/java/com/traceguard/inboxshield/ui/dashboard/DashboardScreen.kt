package com.traceguard.inboxshield.ui.dashboard

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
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
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.traceguard.inboxshield.ui.theme.ShieldColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DashboardScreen(viewModel: DashboardViewModel = hiltViewModel()) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()

    Scaffold(
        containerColor = ShieldColors.SurfaceWarm,
        topBar = {
            TopAppBar(title = { Text("Dashboard", style = MaterialTheme.typography.titleMedium) })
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
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                VerdictCountCard("SAFE", state.safeCount, ShieldColors.SafeBg, ShieldColors.SafeFg, ShieldColors.SafeBorder, Modifier.weight(1f))
                VerdictCountCard("SUSPICIOUS", state.suspiciousCount, ShieldColors.SuspiciousBg, ShieldColors.SuspiciousFg, ShieldColors.SuspiciousBorder, Modifier.weight(1f))
                VerdictCountCard("BLOCKED", state.blockedCount, ShieldColors.BlockedBg, ShieldColors.BlockedFg, ShieldColors.BlockedBorder, Modifier.weight(1f))
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ShieldColors.SurfaceCard,
                border = BorderStroke(1.dp, ShieldColors.Hairline),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("Last 7 Days", style = MaterialTheme.typography.titleMedium)
                    Spacer(modifier = Modifier.height(12.dp))
                    val maxTotal = (state.last7Days.maxOfOrNull { it.safe + it.flagged } ?: 1).coerceAtLeast(1)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(120.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.Bottom
                    ) {
                        state.last7Days.forEach { day ->
                            val total = day.safe + day.flagged
                            val barHeight = ((total.toFloat() / maxTotal) * 84f).dp
                            Column(
                                horizontalAlignment = Alignment.CenterHorizontally,
                                verticalArrangement = Arrangement.Bottom,
                                modifier = Modifier.weight(1f)
                            ) {
                                Text(total.toString(), style = MaterialTheme.typography.bodySmall)
                                Spacer(modifier = Modifier.height(4.dp))
                                Box(
                                    modifier = Modifier
                                        .fillMaxWidth(0.5f)
                                        .height(barHeight.coerceAtLeast(4.dp))
                                        .background(
                                            if (day.flagged > 0) ShieldColors.BlockedFg else ShieldColors.SafeFg,
                                            RoundedCornerShape(topStart = 4.dp, topEnd = 4.dp)
                                        )
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(day.label, style = MaterialTheme.typography.bodySmall, color = ShieldColors.InkMuted)
                            }
                        }
                    }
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
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text("Top Risky Senders", style = MaterialTheme.typography.titleMedium)
                    if (state.topRiskySenders.isEmpty()) {
                        Text("No flagged senders recorded.", style = MaterialTheme.typography.bodySmall, color = ShieldColors.InkMuted)
                    } else {
                        state.topRiskySenders.forEach { item ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(item.sender, style = MaterialTheme.typography.bodyMedium)
                                Text("${item.count} flagged", style = MaterialTheme.typography.bodySmall, color = ShieldColors.BlockedFg)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun VerdictCountCard(
    label: String,
    count: Int,
    bg: Color,
    fg: Color,
    border: Color,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = bg,
        border = BorderStroke(1.dp, border),
        modifier = modifier
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(count.toString(), style = MaterialTheme.typography.headlineSmall, color = fg)
            Text(label, style = MaterialTheme.typography.labelMedium, color = fg)
        }
    }
}
