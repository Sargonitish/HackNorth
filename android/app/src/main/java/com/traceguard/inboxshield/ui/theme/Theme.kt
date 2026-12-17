package com.traceguard.inboxshield.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object ShieldColors {
    val InkPrimary = Color(0xFF111827)
    val InkSecondary = Color(0xFF4B5563)
    val InkMuted = Color(0xFF6B7280)
    val SurfaceWarm = Color(0xFFF8F9FA)
    val SurfaceCard = Color(0xFFFFFFFF)
    val Hairline = Color(0xFFE5E7EB)

    val SafeBg = Color(0xFFECFDF5)
    val SafeFg = Color(0xFF047857)
    val SafeBorder = Color(0xFFA7F3D0)

    val SuspiciousBg = Color(0xFFFFFBEB)
    val SuspiciousFg = Color(0xFFB45309)
    val SuspiciousBorder = Color(0xFFFDE68A)

    val BlockedBg = Color(0xFFFFF1F2)
    val BlockedFg = Color(0xFFBE123C)
    val BlockedBorder = Color(0xFFFECDD3)
}

private val LightColors = lightColorScheme(
    primary = ShieldColors.InkPrimary,
    onPrimary = Color.White,
    background = ShieldColors.SurfaceWarm,
    onBackground = ShieldColors.InkPrimary,
    surface = ShieldColors.SurfaceCard,
    onSurface = ShieldColors.InkPrimary,
    surfaceVariant = Color(0xFFF1F5F9),
    onSurfaceVariant = ShieldColors.InkSecondary,
    outline = ShieldColors.Hairline,
    error = ShieldColors.BlockedFg,
    onError = Color.White
)

private val ShieldTypography = Typography(
    headlineSmall = TextStyle(
        fontSize = 22.sp,
        lineHeight = 28.sp,
        fontWeight = FontWeight.SemiBold,
        color = ShieldColors.InkPrimary
    ),
    titleMedium = TextStyle(
        fontSize = 16.sp,
        lineHeight = 22.sp,
        fontWeight = FontWeight.SemiBold,
        color = ShieldColors.InkPrimary
    ),
    bodyMedium = TextStyle(
        fontSize = 14.sp,
        lineHeight = 20.sp,
        color = ShieldColors.InkPrimary
    ),
    bodySmall = TextStyle(
        fontSize = 12.sp,
        lineHeight = 16.sp,
        color = ShieldColors.InkSecondary
    ),
    labelMedium = TextStyle(
        fontSize = 12.sp,
        lineHeight = 16.sp,
        fontWeight = FontWeight.SemiBold
    )
)

@Composable
fun InboxShieldTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = LightColors,
        typography = ShieldTypography,
        content = content
    )
}
