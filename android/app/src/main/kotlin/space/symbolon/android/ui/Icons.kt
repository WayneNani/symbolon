package space.symbolon.android.ui

import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.dp

/** The icons of the app: lines on a grid of 24, drawn here so that the app needs no icon library. */
internal object Icons {
    private const val CIRCLE = "M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0z"
    private const val STAR = "M12 3l2.7 5.6l6.1.9l-4.4 4.3l1 6.1L12 17l-5.4 2.9l1-6.1L3.2 9.5l6.1-.9z"

    val lock = icon("M7 11h10a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2zM8 11V8a4 4 0 0 1 8 0v3")
    val search = icon("M4.5 11a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0-13 0zM16 16l4 4")
    val plus = icon("M12 5v14M5 12h14")
    val close = icon("M6 6l12 12M18 6L6 18")
    val copy = icon("M11 9h7a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2h-7a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2zM5 15V6a2 2 0 0 1 2-2h8")
    val key = icon("M4 15a4 4 0 1 0 8 0a4 4 0 1 0-8 0zM11 12l8-8M16 7l3 3")
    val people = icon("M5.6 8a3.4 3.4 0 1 0 6.8 0a3.4 3.4 0 1 0-6.8 0zM3 20c0-4 3-6 6-6s6 2 6 6M16 5a3.3 3.3 0 0 1 0 6.5M18 14.5c2 .8 3 2.6 3 5.5")
    val shield = icon("M12 3L5 6v5c0 5 3 8 7 10c4-2 7-5 7-10V6z")
    val user = icon("M8 8a4 4 0 1 0 8 0a4 4 0 1 0-8 0zM4 21c0-5 4-7 8-7s8 2 8 7")
    val done = icon("${CIRCLE}M8 12.5l2.7 2.7L16 9.5")
    val error = icon("${CIRCLE}M12 7.5V13M12 16.5v.1")
    val info = icon("${CIRCLE}M12 11v5.5M12 7.6v.1")
    val back = icon("M19 12H5M11 6l-6 6l6 6")
    val next = icon("M9 6l6 6l-6 6")
    val down = icon("M6 9l6 6l6-6")
    val more = icon("M12 5v.1M12 12v.1M12 19v.1", 3f)
    val show = icon("M2.5 12S6 5.5 12 5.5S21.5 12 21.5 12S18 18.5 12 18.5S2.5 12 2.5 12zM9.2 12a2.8 2.8 0 1 0 5.6 0a2.8 2.8 0 1 0-5.6 0z")
    val hide = icon("M2.5 12S6 5.5 12 5.5S21.5 12 21.5 12S18 18.5 12 18.5S2.5 12 2.5 12zM4.5 19.5l15-15")
    val edit = icon("M4 20h4L19 9l-4-4L4 16z")
    val sync = icon("M20 11a8 8 0 0 0-14-4L4 9M4 4v5h5M4 13a8 8 0 0 0 14 4l2-2M20 20v-5h-5")
    val phone = icon("M9 3h6a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2zM11 18h2")
    val bell = icon("M6 16v-5a6 6 0 0 1 12 0v5l1.5 2h-15zM10 21h4")
    val open = icon("M14 4h6v6M20 4l-9 9M18 14v5H5V6h5")
    val paper = icon("M6 3h9l4 4v14H6zM9 12h7M9 16h7")
    val bot = icon("M8 8h8a3 3 0 0 1 3 3v5a3 3 0 0 1-3 3H8a3 3 0 0 1-3-3v-5a3 3 0 0 1 3-3zM12 8V4M9.5 13v.1M14.5 13v.1")
    val list = icon("M9 6h11M9 12h11M9 18h11M4.5 6v.1M4.5 12v.1M4.5 18v.1")
    val download = icon("M12 4v11M7 11l5 5l5-5M5 20h14")
    val link = icon("M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1")
    val move = icon("M3 7V5h6l2 2h10v12H3v-4M3 11h9M9 8l3 3l-3 3")
    val trash = icon("M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5")
    val sliders = icon("M4 8h8M16 8h4M4 16h4M12 16h8M12 8a2 2 0 1 0 4 0a2 2 0 1 0-4 0zM8 16a2 2 0 1 0 4 0a2 2 0 1 0-4 0z")
    val home = icon("M4 11l8-7l8 7M6 10v10h12V10M10 20v-6h4v6")

    val star = icon(STAR)
    val starred = icon(STAR, fill = SolidColor(Color.Black))

    private fun icon(path: String, width: Float = 1.9f, fill: SolidColor? = null): ImageVector = ImageVector.Builder(
        defaultWidth = 24.dp, defaultHeight = 24.dp, viewportWidth = 24f, viewportHeight = 24f,
    ).addPath(
        PathParser().parsePathString(path).toNodes(), fill = fill, stroke = SolidColor(Color.Black), strokeLineWidth = width,
        strokeLineCap = StrokeCap.Round, strokeLineJoin = StrokeJoin.Round,
    ).build()
}
