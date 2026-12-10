package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val QwerDarkColorScheme = darkColorScheme(
    primary = CyberEmerald,
    onPrimary = ObsidianVoid,
    primaryContainer = CyberEmeraldDim,
    onPrimaryContainer = CyberEmerald,
    secondary = CyberCyan,
    onSecondary = ObsidianVoid,
    secondaryContainer = CyberCyanDim,
    onSecondaryContainer = CyberCyan,
    tertiary = SeverityMedium,
    onTertiary = ObsidianVoid,
    background = ObsidianVoid,
    onBackground = TextPrimary,
    surface = CarbonSurface,
    onSurface = TextPrimary,
    surfaceVariant = CarbonElevated,
    onSurfaceVariant = TextSecondary,
    outline = CarbonBorder,
    outlineVariant = CarbonBorder.copy(alpha = 0.55f),
    error = SeverityCritical,
    onError = ObsidianVoid
)

val QwerShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp)
)

@Composable
fun QwerTheme(
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = QwerDarkColorScheme,
        typography = QwerTypography,
        shapes = QwerShapes,
        content = content
    )
}
