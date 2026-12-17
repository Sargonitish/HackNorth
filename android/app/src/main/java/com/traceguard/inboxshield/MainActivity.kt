package com.traceguard.inboxshield

import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import com.traceguard.inboxshield.alerts.ThreatAlertNotifier
import com.traceguard.inboxshield.ui.navigation.AppNav
import com.traceguard.inboxshield.ui.theme.InboxShieldTheme
import dagger.hilt.android.AndroidEntryPoint

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val initialMessageId = intent?.getStringExtra(ThreatAlertNotifier.EXTRA_MESSAGE_ID)
        setContent {
            InboxShieldTheme {
                AppNav(initialMessageId = initialMessageId)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
    }
}
