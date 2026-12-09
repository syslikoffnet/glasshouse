/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.theme

import androidx.compose.ui.graphics.Color

/*
 * Палитра GLASSHOUSE 2.
 *
 * Задача — не «витрина», а рабочий инструмент: плотные списки, спокойные акценты,
 * тёмная тема как основная (инструмент открывают вечером и в дороге), светлая — для солнца.
 * Плоские поверхности вместо стекла, один акцент, цвет только там, где он несёт смысл:
 * уровни риска, ошибки, ссылки.
 */

/* ---------- светлая: холодная нейтральная база, синий акцент ---------- */
val LightPrimary = Color(0xFF2F55D4)
val LightOnPrimary = Color(0xFFFFFFFF)
val LightPrimaryContainer = Color(0xFFE6EBFC)
val LightOnPrimaryContainer = Color(0xFF152A6B)

val LightSecondary = Color(0xFF4B5563)
val LightOnSecondary = Color(0xFFFFFFFF)
val LightSecondaryContainer = Color(0xFFEDEFF3)
val LightOnSecondaryContainer = Color(0xFF1B212B)

val LightTertiary = Color(0xFF0E7490)
val LightOnTertiary = Color(0xFFFFFFFF)
val LightTertiaryContainer = Color(0xFFDDF3F8)
val LightOnTertiaryContainer = Color(0xFF06313D)

val LightError = Color(0xFFC93B3D)
val LightOnError = Color(0xFFFFFFFF)
val LightErrorContainer = Color(0xFFFBE7E7)
val LightOnErrorContainer = Color(0xFF4A1011)

val LightBackground = Color(0xFFF4F5F7)
val LightOnBackground = Color(0xFF14171C)
val LightSurface = Color(0xFFFFFFFF)
val LightOnSurface = Color(0xFF14171C)
val LightSurfaceVariant = Color(0xFFEEF0F4)
val LightOnSurfaceVariant = Color(0xFF5A6472)
val LightOutline = Color(0xFFD3D8E0)
val LightOutlineVariant = Color(0xFFE4E7EC)
val LightScrim = Color(0xFF000000)

val LightInverseSurface = Color(0xFF22262E)
val LightInverseOnSurface = Color(0xFFF2F4F7)
val LightInversePrimary = Color(0xFF9DB2FF)

val LightSurfaceDim = Color(0xFFE3E6EB)
val LightSurfaceBright = Color(0xFFFFFFFF)
val LightSurfaceContainerLowest = Color(0xFFFFFFFF)
val LightSurfaceContainerLow = Color(0xFFFAFBFC)
val LightSurfaceContainer = Color(0xFFF0F2F6)
val LightSurfaceContainerHigh = Color(0xFFE9ECF1)
val LightSurfaceContainerHighest = Color(0xFFE2E6EC)

/* ---------- тёмная: графит, не чёрный, акцент светлее ---------- */
val DarkPrimary = Color(0xFF6C8EFF)
val DarkOnPrimary = Color(0xFF0A1637)
val DarkPrimaryContainer = Color(0xFF1B2A55)
val DarkOnPrimaryContainer = Color(0xFFD3DDFF)

val DarkSecondary = Color(0xFFA9B2C1)
val DarkOnSecondary = Color(0xFF141A22)
val DarkSecondaryContainer = Color(0xFF232A35)
val DarkOnSecondaryContainer = Color(0xFFDCE2EC)

val DarkTertiary = Color(0xFF5BC0D8)
val DarkOnTertiary = Color(0xFF032630)
val DarkTertiaryContainer = Color(0xFF123A45)
val DarkOnTertiaryContainer = Color(0xFFC6EDF6)

val DarkError = Color(0xFFF2686A)
val DarkOnError = Color(0xFF2C0C0D)
val DarkErrorContainer = Color(0xFF3E1618)
val DarkOnErrorContainer = Color(0xFFFFDAD9)

val DarkBackground = Color(0xFF0B0D11)
val DarkOnBackground = Color(0xFFE7EAF0)
val DarkSurface = Color(0xFF101319)
val DarkOnSurface = Color(0xFFE7EAF0)
val DarkSurfaceVariant = Color(0xFF1A1F29)
val DarkOnSurfaceVariant = Color(0xFF98A1B2)
val DarkOutline = Color(0xFF2A313D)
val DarkOutlineVariant = Color(0xFF1F242E)
val DarkScrim = Color(0xFF000000)

val DarkInverseSurface = Color(0xFFE7EAF0)
val DarkInverseOnSurface = Color(0xFF14171C)
val DarkInversePrimary = Color(0xFF2F55D4)

val DarkSurfaceDim = Color(0xFF0A0C10)
val DarkSurfaceBright = Color(0xFF232A35)
val DarkSurfaceContainerLowest = Color(0xFF07090C)
val DarkSurfaceContainerLow = Color(0xFF0E1116)
val DarkSurfaceContainer = Color(0xFF151922)
val DarkSurfaceContainerHigh = Color(0xFF1B2029)
val DarkSurfaceContainerHighest = Color(0xFF212734)

/**
 * Семантические токены, которых нет в Material: уровни риска, код, отступы списков.
 * Читаются из любого места через `GlassTokens.of(isDark)`.
 */
class GlassTokens(
    val riskCritical: Color,
    val riskHigh: Color,
    val riskMedium: Color,
    val riskLow: Color,
    val riskInfo: Color,
    val riskCriticalBg: Color,
    val riskHighBg: Color,
    val riskMediumBg: Color,
    val riskLowBg: Color,
    val riskInfoBg: Color,
    val codeBackground: Color,
    val codeText: Color,
    val codeKeyword: Color,
    val codeString: Color,
    val codeComment: Color,
    val codeNumber: Color,
    val codeDim: Color,
    val hairline: Color,
    val hairlineStrong: Color,
    val accentWeak: Color
) {
    companion object {
        private val Light = GlassTokens(
            riskCritical = Color(0xFFC93B3D),
            riskHigh = Color(0xFFC2661F),
            riskMedium = Color(0xFF9A7A15),
            riskLow = Color(0xFF1E7F52),
            riskInfo = Color(0xFF5A6B85),
            riskCriticalBg = Color(0x17C93B3D),
            riskHighBg = Color(0x17C2661F),
            riskMediumBg = Color(0x1A9A7A15),
            riskLowBg = Color(0x171E7F52),
            riskInfoBg = Color(0x175A6B85),
            codeBackground = Color(0xFF0F1319),
            codeText = Color(0xFFC8D3E4),
            codeKeyword = Color(0xFFB49BFF),
            codeString = Color(0xFF7FC8E8),
            codeComment = Color(0xFF5C6A80),
            codeNumber = Color(0xFFE8C07D),
            codeDim = Color(0xFF5D6B80),
            hairline = Color(0xFFE4E7EC),
            hairlineStrong = Color(0xFFD3D8E0),
            accentWeak = Color(0x142F55D4)
        )

        private val Dark = GlassTokens(
            riskCritical = Color(0xFFF2686A),
            riskHigh = Color(0xFFF0975B),
            riskMedium = Color(0xFFE0C05E),
            riskLow = Color(0xFF59C48A),
            riskInfo = Color(0xFF8D9BB2),
            riskCriticalBg = Color(0x1FF2686A),
            riskHighBg = Color(0x1FF0975B),
            riskMediumBg = Color(0x1FE0C05E),
            riskLowBg = Color(0x1F59C48A),
            riskInfoBg = Color(0x1F8D9BB2),
            codeBackground = Color(0xFF080A0E),
            codeText = Color(0xFFC6D1E2),
            codeKeyword = Color(0xFFB9A4FF),
            codeString = Color(0xFF8FD3EF),
            codeComment = Color(0xFF5A677C),
            codeNumber = Color(0xFFEBCB8B),
            codeDim = Color(0xFF4F5B6E),
            hairline = Color(0xFF1F242E),
            hairlineStrong = Color(0xFF2A313D),
            accentWeak = Color(0x226C8EFF)
        )

        @androidx.compose.runtime.Composable
        fun current(isDark: Boolean): GlassTokens = if (isDark) Dark else Light
    }
}
