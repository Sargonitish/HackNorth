package com.traceguard.inboxshield

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import com.traceguard.inboxshield.ui.navigation.AppNav
import com.traceguard.inboxshield.ui.theme.InboxShieldTheme
import dagger.hilt.android.AndroidEntryPoint

@AndroidEntryPoint
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            InboxShieldTheme {
                AppNav()
            }
        }
    }
}
