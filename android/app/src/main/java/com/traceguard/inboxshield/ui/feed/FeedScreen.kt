package com.traceguard.inboxshield.ui.feed

import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Email
import androidx.compose.material.icons.filled.Notifications
import androidx.compose.material.icons.filled.Phone
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.traceguard.inboxshield.capture.GmailAuthHelper
import com.traceguard.inboxshield.domain.model.Message
import com.traceguard.inboxshield.domain.model.MessageSource
import com.traceguard.inboxshield.domain.model.RiskVerdict
import com.traceguard.inboxshield.domain.rules.IntentUrlExtractor
import com.traceguard.inboxshield.ui.link.LinkCheckActivity
import com.traceguard.inboxshield.ui.theme.ShieldColors
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun FeedScreen(
    onOpenMessage: (String) -> Unit,
    viewModel: FeedViewModel = hiltViewModel()
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val gmailConnected = GmailAuthHelper.connectedEmail(context) != null
    var clipboardHint by remember { mutableStateOf<String?>(null) }

    Scaffold(
        containerColor = ShieldColors.SurfaceWarm,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("Inbox Shield", style = MaterialTheme.typography.titleMedium)
                        Text(
                            text = "${state.totalCount} messages scanned locally",
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                },
                actions = {
                    if (gmailConnected) {
                        IconButton(
                            onClick = viewModel::syncGmailNow,
                            enabled = !state.isSyncingGmail
                        ) {
                            Icon(Icons.Default.Refresh, contentDescription = "Sync Gmail")
                        }
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
        ) {
            state.syncStatus?.let { status ->
                Text(
                    text = status,
                    style = MaterialTheme.typography.bodySmall,
                    color = ShieldColors.InkSecondary,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
                )
            }
            state.availableUpdate?.let { update ->
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = ShieldColors.SuspiciousBg,
                    border = BorderStroke(1.dp, ShieldColors.SuspiciousBorder),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = "Update available: v${update.versionName}",
                                style = MaterialTheme.typography.titleMedium,
                                color = ShieldColors.SuspiciousFg
                            )
                            Text(
                                text = "Tap Update to open the download page and reinstall.",
                                style = MaterialTheme.typography.bodySmall,
                                color = ShieldColors.InkSecondary
                            )
                        }
                        Button(
                            onClick = {
                                context.startActivity(
                                    Intent(Intent.ACTION_VIEW, Uri.parse(update.downloadPageUrl))
                                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                                )
                            }
                        ) {
                            Text("Update")
                        }
                    }
                }
            }

            OutlinedTextField(
                value = state.query,
                onValueChange = viewModel::setQuery,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                placeholder = { Text("Search sender, app, or message text") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = "Search") },
                trailingIcon = {
                    if (state.query.isNotEmpty()) {
                        IconButton(onClick = { viewModel.setQuery("") }) {
                            Icon(Icons.Default.Close, contentDescription = "Clear search")
                        }
                    }
                },
                singleLine = true,
                shape = RoundedCornerShape(12.dp)
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 2.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedButton(
                    onClick = {
                        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val clipText = cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString().orEmpty()
                        val url = IntentUrlExtractor.extractAllFromText(clipText).firstOrNull()
                        if (url != null) {
                            clipboardHint = null
                            context.startActivity(
                                Intent(context, LinkCheckActivity::class.java).apply {
                                    putExtra(LinkCheckActivity.EXTRA_DIRECT_URL, url)
                                }
                            )
                        } else {
                            clipboardHint = "No valid http/https link found in clipboard."
                        }
                    }
                ) {
                    Text("Check Copied Link")
                }
                clipboardHint?.let { hint ->
                    Text(hint, style = MaterialTheme.typography.bodySmall, color = ShieldColors.InkMuted)
                }
            }

            LazyRow(
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 4.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                items(FeedFilter.entries) { filter ->
                    FilterChip(
                        selected = state.filter == filter,
                        onClick = { viewModel.setFilter(filter) },
                        label = { Text(filter.label) }
                    )
                }
            }

            if (state.groups.isEmpty()) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(24.dp),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "No matching messages in this view.",
                        style = MaterialTheme.typography.bodyMedium,
                        color = ShieldColors.InkSecondary
                    )
                }
            } else {
                LazyColumn(
                    modifier = Modifier.fillMaxSize(),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    state.groups.forEach { group ->
                        item(key = "header_${group.dayLabel}") {
                            Text(
                                text = group.dayLabel,
                                style = MaterialTheme.typography.labelMedium,
                                color = ShieldColors.InkMuted,
                                modifier = Modifier.padding(top = 8.dp, bottom = 4.dp)
                            )
                        }
                        items(group.messages, key = { it.id }) { msg ->
                            SwipeableMessageRow(
                                message = msg,
                                onClick = { onOpenMessage(msg.id) },
                                onArchive = { viewModel.archive(msg.id) }
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun SwipeableMessageRow(
    message: Message,
    onClick: () -> Unit,
    onArchive: () -> Unit
) {
    val dismissState = rememberSwipeToDismissBoxState(
        confirmValueChange = { value ->
            if (value == SwipeToDismissBoxValue.EndToStart || value == SwipeToDismissBoxValue.StartToEnd) {
                onArchive()
                true
            } else {
                false
            }
        }
    )

    SwipeToDismissBox(
        state = dismissState,
        backgroundContent = {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(ShieldColors.Hairline, RoundedCornerShape(12.dp))
                    .padding(horizontal = 20.dp),
                contentAlignment = Alignment.CenterEnd
            ) {
                Text("Archive", style = MaterialTheme.typography.labelMedium, color = ShieldColors.InkSecondary)
            }
        }
    ) {
        MessageRowCard(message = message, onClick = onClick)
    }
}

@Composable
private fun MessageRowCard(
    message: Message,
    onClick: () -> Unit
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(12.dp),
        color = ShieldColors.SurfaceCard,
        border = BorderStroke(1.dp, ShieldColors.Hairline)
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.Top
        ) {
            SourceIconBadge(source = message.source)
            Column(modifier = Modifier.weight(1f)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = message.sender,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )
                    Text(
                        text = formatTime(message.timestampMillis),
                        style = MaterialTheme.typography.bodySmall,
                        color = ShieldColors.InkMuted,
                        modifier = Modifier.padding(start = 8.dp)
                    )
                }
                if (message.title.isNotBlank()) {
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = message.title,
                        style = MaterialTheme.typography.bodyMedium.copy(fontWeight = FontWeight.Medium),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                Spacer(modifier = Modifier.height(2.dp))
                Text(
                    text = message.body,
                    style = MaterialTheme.typography.bodySmall,
                    color = ShieldColors.InkSecondary,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    RiskChip(verdict = message.verdict)
                    Text(
                        text = message.app,
                        style = MaterialTheme.typography.bodySmall,
                        color = ShieldColors.InkMuted
                    )
                }
            }
        }
    }
}

@Composable
private fun SourceIconBadge(source: MessageSource) {
    val icon = when (source) {
        MessageSource.SMS -> Icons.Default.Phone
        MessageSource.EMAIL -> Icons.Default.Email
        MessageSource.NOTIFICATION -> Icons.Default.Notifications
    }
    val label = when (source) {
        MessageSource.SMS -> "SMS"
        MessageSource.EMAIL -> "Email"
        MessageSource.NOTIFICATION -> "Notification"
    }
    Surface(
        shape = RoundedCornerShape(10.dp),
        color = ShieldColors.SurfaceWarm,
        border = BorderStroke(1.dp, ShieldColors.Hairline),
        modifier = Modifier.size(36.dp)
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                imageVector = icon,
                contentDescription = label,
                tint = ShieldColors.InkSecondary,
                modifier = Modifier.size(18.dp)
            )
        }
    }
}

@Composable
fun RiskChip(verdict: RiskVerdict) {
    val (bg, fg, border) = when (verdict) {
        RiskVerdict.SAFE -> Triple(ShieldColors.SafeBg, ShieldColors.SafeFg, ShieldColors.SafeBorder)
        RiskVerdict.SUSPICIOUS -> Triple(ShieldColors.SuspiciousBg, ShieldColors.SuspiciousFg, ShieldColors.SuspiciousBorder)
        RiskVerdict.BLOCKED -> Triple(ShieldColors.BlockedBg, ShieldColors.BlockedFg, ShieldColors.BlockedBorder)
        RiskVerdict.CONTENT_REDACTED_BY_OS -> Triple(ShieldColors.SurfaceWarm, ShieldColors.InkSecondary, ShieldColors.Hairline)
    }
    val label = if (verdict == RiskVerdict.CONTENT_REDACTED_BY_OS) "REDACTED BY OS" else verdict.name
    Surface(
        shape = RoundedCornerShape(999.dp),
        color = bg,
        border = BorderStroke(1.dp, border)
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = fg,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 3.dp)
        )
    }
}

private fun formatTime(millis: Long): String =
    SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(millis))
