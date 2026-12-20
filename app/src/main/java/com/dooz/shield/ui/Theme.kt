package com.dooz.shield.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val LightColors = lightColorScheme(
    primary = Color(0xFF176B5B),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD8F3E9),
    onPrimaryContainer = Color(0xFF073C32),
    secondary = Color(0xFF7A5AF8),
    onSecondary = Color(0xFFFFFFFF),
    secondaryContainer = Color(0xFFEAE4FF),
    onSecondaryContainer = Color(0xFF2E1A70),
    background = Color(0xFFF5F8F7),
    onBackground = Color(0xFF17211F),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF17211F),
    surfaceVariant = Color(0xFFE8EFEC),
    onSurfaceVariant = Color(0xFF52615C),
    error = Color(0xFFB3261E),
    onError = Color(0xFFFFFFFF),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF72D6BD),
    onPrimary = Color(0xFF073C32),
    primaryContainer = Color(0xFF174F43),
    onPrimaryContainer = Color(0xFFD8F3E9),
    secondary = Color(0xFFB9A7FF),
    onSecondary = Color(0xFF2E1A70),
    secondaryContainer = Color(0xFF44367A),
    onSecondaryContainer = Color(0xFFEAE4FF),
    background = Color(0xFF101715),
    onBackground = Color(0xFFECF5F1),
    surface = Color(0xFF19231F),
    onSurface = Color(0xFFECF5F1),
    surfaceVariant = Color(0xFF2A3832),
    onSurfaceVariant = Color(0xFFB5C6BF),
    error = Color(0xFFF2B8B5),
    onError = Color(0xFF601410),
)

private val AppTypography = Typography(
    displaySmall = Typography().displaySmall.copy(
        fontWeight = FontWeight.Bold,
        letterSpacing = (-0.5).sp,
    ),
    headlineMedium = Typography().headlineMedium.copy(
        fontWeight = FontWeight.Bold,
    ),
    titleLarge = Typography().titleLarge.copy(
        fontWeight = FontWeight.SemiBold,
    ),
    bodyLarge = Typography().bodyLarge.copy(lineHeight = 24.sp),
    labelLarge = Typography().labelLarge.copy(
        fontWeight = FontWeight.SemiBold,
    ),
)

private val AppShapes = Shapes(
    extraSmall = androidx.compose.foundation.shape.RoundedCornerShape(8.dp),
    small = androidx.compose.foundation.shape.RoundedCornerShape(12.dp),
    medium = androidx.compose.foundation.shape.RoundedCornerShape(18.dp),
    large = androidx.compose.foundation.shape.RoundedCornerShape(24.dp),
    extraLarge = androidx.compose.foundation.shape.RoundedCornerShape(28.dp),
)

@Composable
fun DoozShieldTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        typography = AppTypography,
        shapes = AppShapes,
        content = content,
    )
}
