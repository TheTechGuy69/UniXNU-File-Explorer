// SPDX-License-Identifier: GPL-3.0-or-later
// Author: TheTechGuy69

package io.github.thetechguy69.unixnu.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val FallbackDarkColors = darkColorScheme(
    primary = Color(0xFF7CB7FF),
    onPrimary = Color(0xFF002F5C),
    primaryContainer = Color(0xFF0D467C),
    secondary = Color(0xFFA8C8F0),
    background = Color(0xFF0F141A),
    surface = Color(0xFF151B23),
    surfaceVariant = Color(0xFF212A36),
)

private val FallbackLightColors = lightColorScheme(
    primary = Color(0xFF125BA8),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFFD5E4FF),
    secondary = Color(0xFF47607A),
    background = Color(0xFFF6F8FC),
    surface = Color(0xFFFFFFFF),
    surfaceVariant = Color(0xFFE4E9F2),
)

@Composable
fun UniXNUTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val context = LocalContext.current
    val colorScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
    } else {
        if (darkTheme) FallbackDarkColors else FallbackLightColors
    }

    MaterialTheme(
        colorScheme = colorScheme,
        content = content,
    )
}
