package com.example.myapplication.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat

private val LightColorScheme = lightColorScheme(
    primary = CalmPrimaryLight,
    onPrimary = CalmOnPrimaryLight,
    primaryContainer = CalmPrimaryContainerLight,
    onPrimaryContainer = CalmOnPrimaryContainerLight,
    secondary = CalmSecondaryLight,
    onSecondary = CalmOnSecondaryLight,
    secondaryContainer = CalmSecondaryContainerLight,
    onSecondaryContainer = CalmOnSecondaryContainerLight,
    background = CalmBackgroundLight,
    onBackground = CalmOnBackgroundLight,
    surface = CalmSurfaceLight,
    onSurface = CalmOnSurfaceLight,
    surfaceVariant = CalmSurfaceVariantLight,
    onSurfaceVariant = CalmOnSurfaceVariantLight,
    outline = CalmOutlineLight
)

private val DarkColorScheme = darkColorScheme(
    primary = CalmPrimaryDark,
    onPrimary = CalmOnPrimaryDark,
    primaryContainer = CalmPrimaryContainerDark,
    onPrimaryContainer = CalmOnPrimaryContainerDark,
    secondary = CalmSecondaryDark,
    onSecondary = CalmOnSecondaryDark,
    secondaryContainer = CalmSecondaryContainerDark,
    onSecondaryContainer = CalmOnSecondaryContainerDark,
    background = CalmBackgroundDark,
    onBackground = CalmOnBackgroundDark,
    surface = CalmSurfaceDark,
    onSurface = CalmOnSurfaceDark,
    surfaceVariant = CalmSurfaceVariantDark,
    onSurfaceVariant = CalmOnSurfaceVariantDark,
    outline = CalmOutlineDark
)

@Composable
fun DeceptiGuardTheme(
    themeMode: String = "SYSTEM",
    darkTheme: Boolean = when (themeMode) {
        "LIGHT" -> false
        "DARK" -> true
        else -> isSystemInDarkTheme()
    },
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme
    val view = LocalView.current
    if (!view.isInEditMode) {
        SideEffect {
            val window = (view.context as? Activity)?.window ?: return@SideEffect
            window.statusBarColor = colorScheme.background.toArgb()
            WindowCompat.getInsetsController(window, view).isAppearanceLightStatusBars = !darkTheme
        }
    }

    MaterialTheme(
        colorScheme = colorScheme,
        typography = CalmTypography,
        shapes = CalmShapes,
        content = content
    )
}
