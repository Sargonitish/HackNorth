package com.traceguard.inboxshield.ui.navigation

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.traceguard.inboxshield.ui.dashboard.DashboardScreen
import com.traceguard.inboxshield.ui.detail.DetailScreen
import com.traceguard.inboxshield.ui.feed.FeedScreen
import com.traceguard.inboxshield.ui.onboarding.OnboardingScreen
import com.traceguard.inboxshield.ui.settings.OemHelpScreen
import com.traceguard.inboxshield.ui.settings.PrivacyPolicyScreen
import com.traceguard.inboxshield.ui.settings.SettingsScreen

object Routes {
    const val ONBOARDING = "onboarding"
    const val FEED = "feed"
    const val DASHBOARD = "dashboard"
    const val SETTINGS = "settings"
    const val OEM_HELP = "oem_help"
    const val PRIVACY = "privacy"
    const val DETAIL = "detail/{messageId}"

    fun detail(messageId: String) = "detail/$messageId"
}

@Composable
fun AppNav(initialMessageId: String? = null) {
    val navController = rememberNavController()
    val startDest = if (!initialMessageId.isNullOrBlank()) Routes.detail(initialMessageId) else Routes.ONBOARDING
    val backStackEntry by navController.currentBackStackEntryAsState()
    val currentRoute = backStackEntry?.destination?.route
    val showBottomBar = currentRoute in setOf(Routes.FEED, Routes.DASHBOARD, Routes.SETTINGS)

    Scaffold(
        bottomBar = {
            if (showBottomBar) {
                NavigationBar {
                    NavigationBarItem(
                        selected = currentRoute == Routes.FEED,
                        onClick = { navController.navigate(Routes.FEED) { launchSingleTop = true } },
                        icon = { Icon(Icons.Default.Home, contentDescription = "Feed") },
                        label = { Text("Feed") }
                    )
                    NavigationBarItem(
                        selected = currentRoute == Routes.DASHBOARD,
                        onClick = { navController.navigate(Routes.DASHBOARD) { launchSingleTop = true } },
                        icon = { Icon(Icons.Default.Info, contentDescription = "Dashboard") },
                        label = { Text("Dashboard") }
                    )
                    NavigationBarItem(
                        selected = currentRoute == Routes.SETTINGS,
                        onClick = { navController.navigate(Routes.SETTINGS) { launchSingleTop = true } },
                        icon = { Icon(Icons.Default.Settings, contentDescription = "Settings") },
                        label = { Text("Settings") }
                    )
                }
            }
        }
    ) { innerPadding ->
        Box(modifier = Modifier.padding(innerPadding)) {
            NavHost(navController = navController, startDestination = startDest) {
                composable(Routes.ONBOARDING) {
                    OnboardingScreen(
                        onContinueToFeed = {
                            navController.navigate(Routes.FEED) {
                                popUpTo(Routes.ONBOARDING) { inclusive = true }
                            }
                        }
                    )
                }
                composable(Routes.FEED) {
                    FeedScreen(onOpenMessage = { id -> navController.navigate(Routes.detail(id)) })
                }
                composable(Routes.DASHBOARD) {
                    DashboardScreen()
                }
                composable(Routes.SETTINGS) {
                    SettingsScreen(
                        onOpenOemHelp = { navController.navigate(Routes.OEM_HELP) },
                        onOpenPrivacyPolicy = { navController.navigate(Routes.PRIVACY) }
                    )
                }
                composable(Routes.OEM_HELP) {
                    OemHelpScreen(onBack = { navController.popBackStack() })
                }
                composable(Routes.PRIVACY) {
                    PrivacyPolicyScreen(onBack = { navController.popBackStack() })
                }
                composable(
                    route = Routes.DETAIL,
                    arguments = listOf(navArgument("messageId") { type = NavType.StringType })
                ) {
                    DetailScreen(onBack = { navController.popBackStack() })
                }
            }
        }
    }
}
