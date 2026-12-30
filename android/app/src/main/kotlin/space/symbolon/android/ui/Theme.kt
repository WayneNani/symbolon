package space.symbolon.android.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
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

/*
 * The colours of the desktop app (ui/src/index.css) in the roles of Material 3. "tertiary" is the colour of success, the
 * lowest container the one of cards.
 */

private val light = lightColorScheme(
    primary = Color(0xFF2F5D50), onPrimary = Color.White, primaryContainer = Color(0xFFDCEBE4), onPrimaryContainer = Color(0xFF1D4438),
    inversePrimary = Color(0xFF7FC2A8),
    secondary = Color(0xFF2F5D50), onSecondary = Color.White, secondaryContainer = Color(0xFFDCEBE4), onSecondaryContainer = Color(0xFF1D4438),
    tertiary = Color(0xFF1A6B43), onTertiary = Color.White, tertiaryContainer = Color(0xFFE2F4EA), onTertiaryContainer = Color(0xFF1A6B43),
    error = Color(0xFFB42318), onError = Color.White, errorContainer = Color(0xFFFDEBE9), onErrorContainer = Color(0xFFB42318),
    background = Color(0xFFF7F7F5), onBackground = Color(0xFF1B1F24), surface = Color(0xFFF7F7F5), onSurface = Color(0xFF1B1F24),
    surfaceVariant = Color(0xFFECEEEB), onSurfaceVariant = Color(0xFF5C646E), outline = Color(0xFF737B84), outlineVariant = Color(0xFFE2E4E1),
    surfaceContainerLowest = Color.White, surfaceContainerLow = Color.White, surfaceContainer = Color(0xFFECEEEB),
    surfaceContainerHigh = Color.White, surfaceContainerHighest = Color(0xFFECEEEB),
)

private val dark = darkColorScheme(
    primary = Color(0xFF7FC2A8), onPrimary = Color(0xFF0F1A16), primaryContainer = Color(0xFF24392F), onPrimaryContainer = Color(0xFFBFE5D5),
    inversePrimary = Color(0xFF2F5D50),
    secondary = Color(0xFF7FC2A8), onSecondary = Color(0xFF0F1A16), secondaryContainer = Color(0xFF24392F), onSecondaryContainer = Color(0xFFBFE5D5),
    tertiary = Color(0xFF6FD19B), onTertiary = Color(0xFF0F1A16), tertiaryContainer = Color(0xFF16291F), onTertiaryContainer = Color(0xFF6FD19B),
    error = Color(0xFFF2867B), onError = Color(0xFF14181C), errorContainer = Color(0xFF3A1D1D), onErrorContainer = Color(0xFFF2867B),
    background = Color(0xFF14181C), onBackground = Color(0xFFE8EAED), surface = Color(0xFF14181C), onSurface = Color(0xFFE8EAED),
    surfaceVariant = Color(0xFF1F252A), onSurfaceVariant = Color(0xFFA0A8B2), outline = Color(0xFF8D959F), outlineVariant = Color(0xFF2F373E),
    surfaceContainerLowest = Color(0xFF1F252A), surfaceContainerLow = Color(0xFF1F252A), surfaceContainer = Color(0xFF1A1F24),
    surfaceContainerHigh = Color(0xFF1F252A), surfaceContainerHighest = Color(0xFF2A3138),
)

/** What needs attention without being an error; Material has no role for it. */
internal val warn: Color @Composable get() = if (isSystemInDarkTheme()) Color(0xFFF0B357) else Color(0xFF8A4F00)
internal val warnContainer: Color @Composable get() = if (isSystemInDarkTheme()) Color(0xFF2E2414) else Color(0xFFFDF1DE)

/** The colours behind the initial of an entry; white is readable on each. */
private val tones = listOf(0xFF3466C2, 0xFFB5531C, 0xFF7A4FC2, 0xFF2D7A3A, 0xFF8A6A00, 0xFF21706F, 0xFFB42E2E).map(::Color)

internal fun tone(title: String): Color = tones[title.hashCode().mod(tones.size)]

// The outlines of text fields and menus are "extra small", those of cards "medium".
private val shapes = Shapes(extraSmall = RoundedCornerShape(12.dp), medium = RoundedCornerShape(18.dp))

private val typography = Typography().run {
    copy(headlineSmall = headlineSmall.copy(fontSize = 22.sp, lineHeight = 28.sp, fontWeight = FontWeight.Medium))
}

@Composable
internal fun SymbolonTheme(content: @Composable () -> Unit) =
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) dark else light, shapes = shapes, typography = typography, content = content)
