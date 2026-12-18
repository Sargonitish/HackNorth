package com.traceguard.inboxshield.ui.link

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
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
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import com.traceguard.inboxshield.alerts.ThreatAlertNotifier
import com.traceguard.inboxshield.domain.model.RiskVerdict
import com.traceguard.inboxshield.domain.rules.IntentUrlExtractor
import com.traceguard.inboxshield.domain.usecase.CheckLinkUseCase
import com.traceguard.inboxshield.domain.usecase.LinkCheckResult
import com.traceguard.inboxshield.ui.theme.InboxShieldTheme
import com.traceguard.inboxshield.ui.theme.ShieldColors
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject

@AndroidEntryPoint
class LinkCheckActivity : ComponentActivity() {

    @Inject
    lateinit var checkLink: CheckLinkUseCase

    private var urlsState by mutableStateOf<List<String>>(emptyList())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        consumeIntent(intent)
        setContent {
            InboxShieldTheme {
                LinkCheckScreen(
                    urls = urlsState,
                    checkLink = checkLink,
                    onClose = { finish() }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        consumeIntent(intent)
    }

    private fun consumeIntent(incoming: Intent?) {
        val direct = incoming?.getStringExtra(EXTRA_DIRECT_URL)?.let { IntentUrlExtractor.validateHttpUrl(it) }
        val extracted = if (direct != null) listOf(direct) else IntentUrlExtractor.extractFromIntent(incoming)
        urlsState = extracted
        // Clear consumed intent so configuration changes (rotation) don't re-trigger stale data.
        setIntent(Intent())
    }

    companion object {
        const val EXTRA_DIRECT_URL = "extra_direct_url"

        fun createOpenInBrowserChooser(context: Context, url: String): Intent {
            val viewIntent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
            return Intent.createChooser(viewIntent, "Open link with").apply {
                putExtra(
                    Intent.EXTRA_EXCLUDE_COMPONENTS,
                    arrayOf(ComponentName(context, LinkCheckActivity::class.java))
                )
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LinkCheckScreen(
    urls: List<String>,
    checkLink: CheckLinkUseCase,
    onClose: () -> Unit
) {
    val context = LocalContext.current
    var results by remember(urls) { mutableStateOf<List<LinkCheckResult>>(emptyList()) }
    var loading by remember(urls) { mutableStateOf(true) }

    LaunchedEffect(urls) {
        loading = true
        results = urls.map { checkLink(it) }
        loading = false
    }

    Scaffold(
        containerColor = ShieldColors.SurfaceWarm,
        topBar = {
            TopAppBar(title = { Text("Link Safety Check", style = MaterialTheme.typography.titleMedium) })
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
            if (urls.isEmpty()) {
                Text(
                    text = "No valid http or https link found (unsupported or oversized URL rejected).",
                    style = MaterialTheme.typography.bodyMedium
                )
                Button(onClick = onClose, modifier = Modifier.fillMaxWidth()) { Text("Close") }
                return@Scaffold
            }

            if (loading) {
                CircularProgressIndicator()
                Text("Checking link safety...", style = MaterialTheme.typography.bodySmall)
                return@Scaffold
            }

            results.forEach { res ->
                val (bg, fg, border, label) = when (res.verdict) {
                    RiskVerdict.SAFE -> Quad(ShieldColors.SafeBg, ShieldColors.SafeFg, ShieldColors.SafeBorder, "No known threats found")
                    RiskVerdict.SUSPICIOUS -> Quad(ShieldColors.SuspiciousBg, ShieldColors.SuspiciousFg, ShieldColors.SuspiciousBorder, "SUSPICIOUS")
                    RiskVerdict.BLOCKED -> Quad(ShieldColors.BlockedBg, ShieldColors.BlockedFg, ShieldColors.BlockedBorder, "BLOCKED")
                    RiskVerdict.CONTENT_REDACTED_BY_OS -> Quad(ShieldColors.SurfaceWarm, ShieldColors.InkSecondary, ShieldColors.Hairline, "UNKNOWN")
                }

                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = ShieldColors.SurfaceCard,
                    border = BorderStroke(1.dp, border),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = bg,
                            border = BorderStroke(1.dp, border)
                        ) {
                            Text(
                                text = "$label (${res.score}/100)",
                                style = MaterialTheme.typography.labelMedium,
                                color = fg,
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                            )
                        }

                        Text(
                            text = res.defangedUrl,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace
                        )

                        res.resolvedUrl?.takeIf { it != res.originalUrl }?.let { resolved ->
                            Text(
                                text = "Resolves to: ${ThreatAlertNotifier.defangUrl(resolved)}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = ShieldColors.InkSecondary
                            )
                        }

                        if (res.degraded) {
                            Text(
                                text = "Limited check: some remote threat feeds were unavailable.",
                                style = MaterialTheme.typography.bodySmall,
                                color = ShieldColors.SuspiciousFg
                            )
                        }

                        res.reasons.forEach { reason ->
                            Text("- $reason", style = MaterialTheme.typography.bodySmall, color = ShieldColors.InkSecondary)
                        }

                        Spacer(modifier = Modifier.height(4.dp))
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            when (res.verdict) {
                                RiskVerdict.SAFE -> {
                                    Button(
                                        onClick = {
                                            context.startActivity(LinkCheckActivity.createOpenInBrowserChooser(context, res.originalUrl))
                                            onClose()
                                        },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text("Open in Browser")
                                    }
                                    OutlinedButton(onClick = onClose, modifier = Modifier.weight(1f)) {
                                        Text("Cancel")
                                    }
                                }
                                RiskVerdict.SUSPICIOUS -> {
                                    OutlinedButton(onClick = onClose, modifier = Modifier.weight(1f)) {
                                        Text("Cancel")
                                    }
                                    OutlinedButton(
                                        onClick = {
                                            context.startActivity(LinkCheckActivity.createOpenInBrowserChooser(context, res.originalUrl))
                                            onClose()
                                        },
                                        modifier = Modifier.weight(1f)
                                    ) {
                                        Text("Open Anyway")
                                    }
                                }
                                else -> {
                                    Button(
                                        onClick = onClose,
                                        colors = ButtonDefaults.buttonColors(containerColor = ShieldColors.BlockedFg),
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        Text("Close (Blocked)")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)
