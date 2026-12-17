package com.traceguard.inboxshield.ui.onboarding

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import com.google.android.gms.auth.api.signin.GoogleSignIn
import com.google.android.gms.auth.api.signin.GoogleSignInOptions
import com.google.android.gms.common.api.Scope
import com.traceguard.inboxshield.capture.GmailSyncWorker
import com.traceguard.inboxshield.domain.usecase.SyncEmailUseCase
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
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.traceguard.inboxshield.ui.theme.ShieldColors

@Composable
fun OnboardingScreen(onContinueToFeed: () -> Unit) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var notificationGranted by remember { mutableStateOf(isNotificationAccessGranted(context)) }
    var postNotifGranted by remember { mutableStateOf(isPostNotificationsGranted(context)) }
    var smsGranted by remember { mutableStateOf(isSmsPermissionGranted(context)) }
    var gmailAccountEmail by remember { mutableStateOf(connectedGmailEmail(context)) }

    val postNotifLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        postNotifGranted = granted
    }

    val smsLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        smsGranted = results[Manifest.permission.RECEIVE_SMS] == true &&
            results[Manifest.permission.READ_SMS] == true
    }

    val gmailSignInLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            val email = connectedGmailEmail(context)
            gmailAccountEmail = email
            if (email != null) {
                GmailSyncWorker.schedulePeriodic(context)
                GmailSyncWorker.triggerOnce(context)
            }
        }
    }

    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                notificationGranted = isNotificationAccessGranted(context)
                postNotifGranted = isPostNotificationsGranted(context)
                smsGranted = isSmsPermissionGranted(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    Scaffold(containerColor = ShieldColors.SurfaceWarm) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(20.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Spacer(modifier = Modifier.height(8.dp))
            Text("Inbox Shield", style = MaterialTheme.typography.headlineSmall)
            Text(
                text = "One offline-first feed for SMS, email, and app notifications. Messages are checked on your device first and never leave the phone unless you opt in.",
                style = MaterialTheme.typography.bodyMedium,
                color = ShieldColors.InkSecondary
            )

            PermissionActionCard(
                title = "1. App Notifications",
                description = "Reads incoming notification titles and text (such as WhatsApp or banking alerts) to flag phishing links and scam prompts.",
                statusText = if (notificationGranted) "Granted" else "Not granted",
                actionLabel = if (notificationGranted) "Review in Settings" else "Grant Notification Access",
                onAction = {
                    context.startActivity(
                        Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS)
                            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    )
                }
            )
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                PermissionActionCard(
                    title = "1b. Threat Alert Banners",
                    description = "Allows Inbox Shield to post immediate heads-up warnings on your phone when a scam or prompt injection is detected.",
                    statusText = if (postNotifGranted) "Granted" else "Not granted",
                    actionLabel = if (postNotifGranted) "Alert Permission Granted" else "Allow Threat Alerts",
                    onAction = {
                        if (!postNotifGranted) {
                            postNotifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
                        }
                    }
                )
            }
            PermissionActionCard(
                title = "2. SMS Messages",
                description = "Checks incoming SMS for OTP theft, KYC scams, and shortened URLs. You can deny this permission and still use the rest of the app.",
                statusText = if (smsGranted) "Granted" else "Not granted",
                actionLabel = if (smsGranted) "SMS Permission Granted" else "Allow SMS Scanning",
                onAction = {
                    if (!smsGranted) {
                        smsLauncher.launch(
                            arrayOf(
                                Manifest.permission.RECEIVE_SMS,
                                Manifest.permission.READ_SMS
                            )
                        )
                    }
                }
            )
            PermissionActionCard(
                title = "3. Gmail Read-Only Sync",
                description = "Optionally connects with read-only Gmail access to scan incoming emails without scraping the Gmail app.",
                statusText = gmailAccountEmail ?: "Not connected",
                actionLabel = if (gmailAccountEmail != null) "Sync Gmail Now" else "Connect Gmail (Read-Only)",
                onAction = {
                    if (gmailAccountEmail != null) {
                        GmailSyncWorker.triggerOnce(context)
                    } else {
                        val gso = GoogleSignInOptions.Builder(GoogleSignInOptions.DEFAULT_SIGN_IN)
                            .requestEmail()
                            .requestScopes(Scope(SyncEmailUseCase.GMAIL_READONLY_SCOPE))
                            .build()
                        val client = GoogleSignIn.getClient(context, gso)
                        gmailSignInLauncher.launch(client.signInIntent)
                    }
                }
            )

            Spacer(modifier = Modifier.height(8.dp))
            Button(
                onClick = onContinueToFeed,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
            ) {
                Text("Open Feed")
            }
        }
    }
}

private fun isNotificationAccessGranted(context: Context): Boolean =
    NotificationManagerCompat.getEnabledListenerPackages(context).contains(context.packageName)

private fun isPostNotificationsGranted(context: Context): Boolean {
    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
    return ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
}

private fun isSmsPermissionGranted(context: Context): Boolean =
    ContextCompat.checkSelfPermission(context, Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED &&
        ContextCompat.checkSelfPermission(context, Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED

private fun connectedGmailEmail(context: Context): String? =
    GoogleSignIn.getLastSignedInAccount(context)?.email

@Composable
private fun PermissionActionCard(
    title: String,
    description: String,
    statusText: String,
    actionLabel: String,
    onAction: () -> Unit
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
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(statusText, style = MaterialTheme.typography.labelMedium, color = ShieldColors.InkSecondary)
            }
            Spacer(modifier = Modifier.height(4.dp))
            Text(description, style = MaterialTheme.typography.bodySmall, color = ShieldColors.InkSecondary)
            Spacer(modifier = Modifier.height(10.dp))
            OutlinedButton(onClick = onAction) {
                Text(actionLabel)
            }
        }
    }
}

@Composable
private fun PermissionInfoCard(title: String, description: String) {
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = ShieldColors.SurfaceCard,
        border = BorderStroke(1.dp, ShieldColors.Hairline),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium)
            Spacer(modifier = Modifier.height(4.dp))
            Text(description, style = MaterialTheme.typography.bodySmall, color = ShieldColors.InkSecondary)
        }
    }
}
