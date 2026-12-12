package dev.cluvex.zedsecure.ui.bento

import androidx.compose.material3.ColorScheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.lerp
import dev.cluvex.zedsecure.domain.model.BentoPrefs

@Immutable
class BentoStyle(val colors: BentoColors, val prefs: BentoPrefs, val latin: Boolean)

val LocalBentoStyle = staticCompositionLocalOf { BentoStyle(BentoPalettes.BrandDark, BentoPrefs(), latin = true) }

object Bento {
    val colors: BentoColors
        @Composable @ReadOnlyComposable get() = LocalBentoStyle.current.colors

    val prefs: BentoPrefs
        @Composable @ReadOnlyComposable get() = LocalBentoStyle.current.prefs

    val latin: Boolean
        @Composable @ReadOnlyComposable get() = LocalBentoStyle.current.latin
}


private fun Color.compositeOver(background: Color): Color {
    val a = alpha
    return Color(
        red = red * a + background.red * (1 - a),
        green = green * a + background.green * (1 - a),
        blue = blue * a + background.blue * (1 - a),
        alpha = 1f,
    )
}
