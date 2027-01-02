package space.symbolon.android.ui

import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Badge
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.scale
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalAccessibilityManager
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.colorResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import space.symbolon.android.R

/* What the screens are built of: bars, cards and rows, the displays of a wait, and the messages. */

@Composable
internal fun Heading(text: String) {
    Text(text, style = MaterialTheme.typography.headlineSmall, modifier = Modifier.semantics { heading() })
}

@Composable
internal fun SubHeading(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
}

@Composable
internal fun Section(title: String) = Column(Modifier.padding(top = 16.dp)) { SubHeading(title) }

@Composable
internal fun Small(text: String) =
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

/** Why a step was refused, or a warning before it; TalkBack reads it at once. */
@Composable
internal fun Problem(text: String) = Text(text, color = MaterialTheme.colorScheme.error,
    modifier = Modifier.semantics { liveRegion = LiveRegionMode.Assertive })

/** What can be done besides the main thing. Material's own outline is too faint to be seen on a coloured card. */
@Composable
internal fun SideButton(onClick: () -> Unit, modifier: Modifier = Modifier, enabled: Boolean = true, content: @Composable RowScope.() -> Unit) {
    val c = MaterialTheme.colorScheme
    OutlinedButton(onClick, modifier, enabled, colors = ButtonDefaults.outlinedButtonColors(contentColor = c.primary),
        border = BorderStroke(1.dp, if (enabled) c.outline else c.outlineVariant), content = content)
}

// Bars.

/** A button that is only an icon; [description] says what it does and to what. */
@Composable
internal fun IconAction(icon: ImageVector, description: String, enabled: Boolean = true, act: () -> Unit) =
    IconButton(onClick = act, enabled = enabled) { Icon(icon, description) }

/** The way back, and what else the screen offers at its top. */
@Composable
internal fun BackBar(back: () -> Unit, enabled: Boolean = true, content: @Composable RowScope.() -> Unit = {}) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        IconAction(Icons.back, "Zurück", enabled, back)
        Spacer(Modifier.weight(1f))
        content()
    }
}

/** "Zurück" and "Sperren" at the top of every screen below the tabs, between them the [content] of the screen. */
@Composable
internal fun TopBar(vm: AppViewModel, content: @Composable RowScope.() -> Unit = {}) = BackBar(vm::back) {
    content()
    LockAction(vm)
}

@Composable
internal fun LockAction(vm: AppViewModel) = IconAction(Icons.lock, "Sperren") { vm.lock() }

// Cards.

@Composable
private fun Card(modifier: Modifier, color: Color, line: Color, content: @Composable () -> Unit) =
    Surface(modifier.fillMaxWidth(), MaterialTheme.shapes.medium, color, border = BorderStroke(1.dp, line), content = content)

@Composable
internal fun Panel(
    modifier: Modifier = Modifier,
    color: Color = MaterialTheme.colorScheme.surfaceContainerLowest,
    content: @Composable ColumnScope.() -> Unit,
) = Card(modifier, color, MaterialTheme.colorScheme.outlineVariant) {
    Column(Modifier.padding(horizontal = 14.dp, vertical = 12.dp), Arrangement.spacedBy(4.dp), content = content)
}

/** Somebody or something with what is to say about it and to do with it. */
@Composable
internal fun HolderRow(title: String, content: @Composable ColumnScope.() -> Unit) = Panel(Modifier.padding(vertical = 4.dp)) {
    Text(title, style = MaterialTheme.typography.titleSmall, modifier = Modifier.semantics { heading() })
    content()
}

/** What needs attention but is no error. */
@Composable
internal fun Attention(lines: List<String>, content: @Composable () -> Unit = {}) = Panel(color = warnContainer) {
    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        Icon(Icons.info, null, tint = warn)
        Column(Modifier.weight(1f)) { lines.forEach { Text(it, style = MaterialTheme.typography.bodyMedium) } }
    }
    content()
}

/** Rows in one card. The gaps between them show its colour as lines. */
@Composable
internal fun Rows(content: @Composable ColumnScope.() -> Unit) = MaterialTheme.colorScheme.outlineVariant.let {
    Card(Modifier, it, it) { Column(verticalArrangement = Arrangement.spacedBy(1.dp), content = content) }
}

@Composable
private fun CardRow(modifier: Modifier, content: @Composable RowScope.() -> Unit) = Row(
    modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainerLowest).heightIn(min = 60.dp)
        .padding(start = 14.dp, end = 6.dp, top = 8.dp, bottom = 8.dp),
    Arrangement.spacedBy(4.dp), Alignment.CenterVertically, content,
)

/** A row that opens something: what, why, what to mind ([caution]), and how much waits there, or [more] than that. */
@Composable
internal fun Entry(
    icon: ImageVector, title: String, hint: String = "", count: Int = 0, more: Boolean = false, caution: String = "", open: () -> Unit,
) {
    CardRow(Modifier.clickable(role = Role.Button, onClick = open)) {
        Tile(MaterialTheme.colorScheme.primaryContainer) { Icon(icon, null, tint = MaterialTheme.colorScheme.onPrimaryContainer) }
        Column(Modifier.weight(1f).padding(horizontal = 9.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            if (hint.isNotEmpty()) Small(hint)
            if (caution.isNotEmpty()) Text(caution, color = warn, style = MaterialTheme.typography.bodySmall)
        }
        if (count > 0) Badge(containerColor = MaterialTheme.colorScheme.primary) { Text(if (more) "$count+" else "$count") }
        Icon(Icons.next, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

/** A row with a value under its [label], a [hint] below and what can be done with it. */
@Composable
internal fun ValueRow(
    label: String,
    value: String,
    mono: Boolean = false,
    large: Boolean = false,
    hint: String = "",
    content: @Composable RowScope.() -> Unit = {},
) = CardRow(Modifier) {
    Column(Modifier.weight(1f)) {
        if (label.isNotEmpty()) Small(label)
        Text(value, fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
            color = if (large) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
            style = if (large) MaterialTheme.typography.headlineSmall else MaterialTheme.typography.bodyLarge)
        if (hint.isNotEmpty()) Small(hint)
    }
    content()
}

@Composable
private fun Tile(color: Color, size: Dp = 40.dp, content: @Composable () -> Unit) =
    Box(Modifier.size(size).clip(RoundedCornerShape(percent = 30)).background(color), Alignment.Center) { content() }

/** The initial of an entry in a colour of its own. */
@Composable
internal fun Initial(title: String, size: Dp = 40.dp) = Tile(tone(title), size) {
    val style = if (size > 40.dp) MaterialTheme.typography.headlineSmall else MaterialTheme.typography.titleMedium
    Text(title.trim().take(1).uppercase().ifEmpty { "?" }, Modifier.clearAndSetSemantics {}, Color.White,
        fontWeight = FontWeight.Medium, style = style)
}

// Waiting.

@Composable
internal fun Logo(size: Dp = 92.dp) = Tile(colorResource(R.color.launcher_background), size) {
    Image(painterResource(R.drawable.ic_launcher_foreground), null, Modifier.fillMaxSize().scale(1.25f)) // without the icon's margin
}

/** A page around the logo; the ring turns while something runs that the user waits for. */
@Composable
internal fun LogoPage(title: String, text: String, waits: Boolean, modifier: Modifier = Modifier, content: @Composable () -> Unit = {}) = Column(
    modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 12.dp),
    Arrangement.spacedBy(12.dp, Alignment.CenterVertically), Alignment.CenterHorizontally,
) {
    Box(Modifier.size(124.dp), Alignment.Center) {
        if (waits) CircularProgressIndicator(Modifier.fillMaxSize(), trackColor = MaterialTheme.colorScheme.outlineVariant)
        Logo(if (waits) 68.dp else 92.dp)
    }
    Text(title, style = MaterialTheme.typography.headlineSmall, textAlign = TextAlign.Center, modifier = Modifier.semantics {
        heading()
        if (waits) liveRegion = LiveRegionMode.Polite
    })
    Text(text, color = MaterialTheme.colorScheme.onSurfaceVariant, textAlign = TextAlign.Center)
    content()
}

/** [content], covered while [busy]: what was typed stays, but can neither be touched nor heard, and back waits too. */
@Composable
internal fun Covered(busy: Boolean, title: String, text: String, content: @Composable ColumnScope.() -> Unit) = Box(Modifier.fillMaxSize()) {
    Column(if (busy) Modifier.clearAndSetSemantics {} else Modifier, Arrangement.spacedBy(12.dp), content = content)
    if (!busy) return@Box
    BackHandler {}
    val focus = LocalFocusManager.current
    LaunchedEffect(Unit) { focus.clearFocus() } // closes the keyboard
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) { LogoPage(title, text, waits = true) }
}

/** The line that runs while an action does. What is done at once shows none; its place stays free. */
@Composable
internal fun BusyLine(busy: Boolean) {
    val shown by produceState(false, busy) {
        if (busy) delay(BUSY_AFTER_MS)
        value = busy
    }
    Box(Modifier.fillMaxWidth().height(4.dp)) { if (shown) LinearProgressIndicator(Modifier.fillMaxWidth()) }
}

private const val BUSY_AFTER_MS = 150L

/** The place of entries that are still loading. */
@Composable
internal fun Skeleton() {
    val alpha by rememberInfiniteTransition().animateFloat(1f, .45f, infiniteRepeatable(tween(900), RepeatMode.Reverse))
    Column(Modifier.alpha(alpha).semantics { contentDescription = "Einträge werden geladen" }) {
        repeat(6) {
            Row(Modifier.padding(vertical = 11.dp), Arrangement.spacedBy(13.dp), Alignment.CenterVertically) {
                Tile(MaterialTheme.colorScheme.outlineVariant) {}
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    for ((width, height) in listOf(150.dp to 13.dp, 210.dp to 10.dp)) {
                        Box(Modifier.size(width, height).background(MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(6.dp)))
                    }
                }
            }
        }
    }
}

// Messages.

/** The message of the app at the bottom. One that [leaves] goes by itself, after longer if the user's settings ask for it. */
@Composable
internal fun NoticeArea(notice: Notice?, leaves: Boolean, dismiss: () -> Unit) {
    val accessibility = LocalAccessibilityManager.current
    LaunchedEffect(notice, leaves) {
        if (notice == null || !leaves || notice.kind == Notice.Kind.ERROR) return@LaunchedEffect
        val time = NOTICE_MS + notice.text.length * NOTICE_MS_PER_LETTER
        delay(accessibility?.calculateRecommendedTimeoutMillis(time, containsIcons = true, containsText = true, containsControls = true) ?: time)
        dismiss()
    }
    AnimatedContent(notice, transitionSpec = { (slideInVertically { it } + fadeIn()) togetherWith fadeOut() }) {
        if (it != null) NoticeCard(it, dismiss)
    }
}

private const val NOTICE_MS = 4_000L
private const val NOTICE_MS_PER_LETTER = 50L

@Composable
private fun NoticeCard(n: Notice, dismiss: () -> Unit) {
    val c = MaterialTheme.colorScheme
    val (back, front) = when (n.kind) {
        Notice.Kind.SUCCESS -> c.tertiaryContainer to c.tertiary
        Notice.Kind.HINT -> c.surfaceContainerLowest to c.onSurfaceVariant
        Notice.Kind.ERROR -> c.errorContainer to c.error
    }
    val (icon, name) = when (n.kind) {
        Notice.Kind.SUCCESS -> Icons.done to "Erledigt"
        Notice.Kind.HINT -> Icons.info to "Hinweis"
        Notice.Kind.ERROR -> Icons.error to "Fehler"
    }
    Card(Modifier.padding(12.dp), back, front) {
        Row(Modifier.padding(start = 14.dp, end = 4.dp, top = 4.dp, bottom = 4.dp), Arrangement.spacedBy(12.dp), Alignment.CenterVertically) {
            Icon(icon, name, tint = front)
            Text(n.text, Modifier.weight(1f).padding(vertical = 8.dp).semantics { liveRegion = LiveRegionMode.Polite },
                style = MaterialTheme.typography.bodyMedium)
            IconAction(Icons.close, "Meldung schließen", act = dismiss)
        }
    }
}
