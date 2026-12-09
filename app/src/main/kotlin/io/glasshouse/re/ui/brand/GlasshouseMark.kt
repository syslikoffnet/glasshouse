/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.brand

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * GLASSHOUSE mark: a frosted prism that refracts a beam into an "eye of analysis".
 * Drawn procedurally so it stays crisp at every size and needs no bitmap assets.
 */
@Composable
fun GlasshouseMark(
    modifier: Modifier = Modifier,
    size: Dp = 48.dp,
    animated: Boolean = false
) {
    // Монохромный знак: цвет — только акцент темы, без «радужного стекла».
    val accent = MaterialTheme.colorScheme.primary
    val blue = accent
    val violet = accent.copy(alpha = 0.72f)
    val cyan = accent.copy(alpha = 0.45f)

    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val stroke = (w * 0.055f).coerceAtLeast(1.2f)

        // Outer prism (rounded hexagon-ish slab).
        val prism = Path().apply {
            moveTo(w * 0.5f, h * 0.06f)
            lineTo(w * 0.92f, h * 0.29f)
            lineTo(w * 0.92f, h * 0.71f)
            lineTo(w * 0.5f, h * 0.94f)
            lineTo(w * 0.08f, h * 0.71f)
            lineTo(w * 0.08f, h * 0.29f)
            close()
        }
        drawPath(
            path = prism,
            brush = Brush.linearGradient(
                colors = listOf(blue.copy(alpha = 0.30f), violet.copy(alpha = 0.22f)),
                start = Offset(0f, 0f),
                end = Offset(w, h)
            )
        )
        drawPath(
            path = prism,
            brush = Brush.linearGradient(
                colors = listOf(Color.White.copy(alpha = 0.55f), Color.White.copy(alpha = 0.12f)),
                start = Offset(0f, 0f),
                end = Offset(w, h)
            ),
            style = Stroke(width = stroke)
        )

        // Refracted beam.
        val beam = Path().apply {
            moveTo(w * 0.24f, h * 0.30f)
            lineTo(w * 0.76f, h * 0.70f)
        }
        drawPath(
            path = beam,
            brush = Brush.linearGradient(listOf(cyan, blue, violet)),
            style = Stroke(width = stroke * 1.6f)
        )
        val beam2 = Path().apply {
            moveTo(w * 0.24f, h * 0.70f)
            lineTo(w * 0.76f, h * 0.30f)
        }
        drawPath(
            path = beam2,
            brush = Brush.linearGradient(listOf(violet.copy(alpha = 0.85f), blue.copy(alpha = 0.85f), cyan.copy(alpha = 0.85f))),
            style = Stroke(width = stroke * 0.8f)
        )

        // Aperture ring ("the eye").
        drawCircle(
            color = Color.White.copy(alpha = 0.85f),
            radius = w * 0.115f,
            center = Offset(w * 0.5f, h * 0.5f)
        )
        drawCircle(
            brush = Brush.radialGradient(listOf(cyan, blue)),
            radius = w * 0.075f,
            center = Offset(w * 0.5f, h * 0.5f)
        )
        drawCircle(
            color = Color.White.copy(alpha = 0.35f),
            radius = w * 0.2f,
            center = Offset(w * 0.5f, h * 0.5f),
            style = Stroke(width = stroke * 0.6f)
        )

        // Small specular highlight top-left.
        drawOval(
            color = Color.White.copy(alpha = 0.18f),
            topLeft = Offset(w * 0.16f, h * 0.12f),
            size = Size(w * 0.26f, h * 0.14f)
        )
    }
}

@Composable
fun GlasshouseWordmark(
    modifier: Modifier = Modifier,
    markSize: Dp = 44.dp,
    showTagline: Boolean = true,
    compact: Boolean = false
) {
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Start
    ) {
        GlasshouseMark(size = markSize)
        Spacer(Modifier.width(12.dp))
        Column {
            Text(
                text = "GLASSHOUSE",
                style = if (compact) MaterialTheme.typography.titleMedium else MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Black,
                letterSpacing = 2.4.sp,
                color = MaterialTheme.colorScheme.onBackground
            )
            if (showTagline) {
                Spacer(Modifier.height(1.dp))
                Text(
                    text = "REVERSE ENGINEERING SUITE",
                    style = MaterialTheme.typography.labelSmall,
                    letterSpacing = 1.8.sp,
                    color = MaterialTheme.colorScheme.primary.copy(alpha = 0.85f)
                )
            }
        }
    }
}
