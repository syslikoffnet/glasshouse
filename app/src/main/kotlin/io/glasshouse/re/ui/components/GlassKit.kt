/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.KeyboardArrowDown
import androidx.compose.material.icons.filled.KeyboardArrowUp
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.glasshouse.re.intel.Severity
import io.glasshouse.re.ui.theme.MonoStyle
import io.glasshouse.re.ui.theme.glassTokens

/*
 * Набор примитивов интерфейса: карточка-группа, строка списка, заголовок секции,
 * чипы-фильтры, теги уровней, таблица «ключ — значение», раскрывающаяся находка,
 * блок кода, индикатор выполнения и пустое состояние.
 *
 * Всё плоское: поверхность + волосяная граница, без градиентов, бликов и теней.
 */

/** Группа строк с общей рамкой и скруглением — основной контейнер списков. */
@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    contentPadding: PaddingValues = PaddingValues(0.dp),
    content: @Composable ColumnScope.() -> Unit
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        color = MaterialTheme.colorScheme.surface,
        shape = MaterialTheme.shapes.medium,
        border = androidx.compose.foundation.BorderStroke(1.dp, glassTokens.hairline)
    ) {
        Column(Modifier.padding(contentPadding), content = content)
    }
}

/** Разделитель внутри карточки. */
@Composable
fun GlassDivider(modifier: Modifier = Modifier) {
    Box(
        modifier
            .fillMaxWidth()
            .height(1.dp)
            .background(glassTokens.hairline)
    )
}

/** Заголовок секции: НАХОДКИ · 5 · справа действие. */
@Composable
fun GlassSection(
    title: String,
    count: String? = null,
    action: String? = null,
    onAction: (() -> Unit)? = null,
    modifier: Modifier = Modifier
) {
    Row(
        modifier
            .fillMaxWidth()
            .padding(start = 16.dp, end = 16.dp, top = 18.dp, bottom = 7.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            title.uppercase(),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.2.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        count?.let {
            Spacer(Modifier.width(7.dp))
            Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Spacer(Modifier.weight(1f))
        if (action != null) {
            Text(
                action,
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
                modifier = if (onAction != null) Modifier.clickable { onAction() } else Modifier
            )
        }
    }
}

/** Строка списка: иконка + заголовок/описание + хвост + шеврон. */
@Composable
fun GlassRow(
    title: String,
    subtitle: String? = null,
    icon: ImageVector? = null,
    iconTint: Color? = null,
    iconBackground: Color? = null,
    trailing: String? = null,
    trailingContent: (@Composable () -> Unit)? = null,
    onClick: (() -> Unit)? = null,
    mono: Boolean = false,
    showChevron: Boolean = false,
    modifier: Modifier = Modifier
) {
    Row(
        modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clickable { onClick() } else Modifier)
            .padding(horizontal = 14.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (icon != null) {
            Box(
                Modifier
                    .size(30.dp)
                    .clip(RoundedCornerShape(8.dp))
                    .background(iconBackground ?: MaterialTheme.colorScheme.surfaceContainerHigh),
                contentAlignment = Alignment.Center
            ) {
                Icon(icon, null, tint = iconTint ?: MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(17.dp))
            }
            Spacer(Modifier.width(12.dp))
        }
        Column(Modifier.weight(1f)) {
            Text(
                title,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
                fontFamily = if (mono) FontFamily.Monospace else null,
                fontSize = if (mono) 12.5.sp else 14.sp,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            subtitle?.let {
                Text(
                    it,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontFamily = if (mono) FontFamily.Monospace else null,
                    fontSize = if (mono) 11.sp else 12.sp,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(top = 2.dp)
                )
            }
        }
        if (trailing != null) {
            Spacer(Modifier.width(10.dp))
            Text(
                trailing,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontFamily = FontFamily.Monospace
            )
        }
        trailingContent?.invoke()
        if (showChevron) {
            Spacer(Modifier.width(4.dp))
            Text("›", style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** Чип-фильтр. */
@Composable
fun GlassChip(
    text: String,
    selected: Boolean = false,
    count: String? = null,
    onClick: () -> Unit
) {
    val tokens = glassTokens
    Row(
        Modifier
            .clip(RoundedCornerShape(7.dp))
            .background(if (selected) tokens.accentWeak else Color.Transparent)
            .border(
                1.dp,
                if (selected) MaterialTheme.colorScheme.primary.copy(alpha = 0.45f) else tokens.hairlineStrong,
                RoundedCornerShape(7.dp)
            )
            .clickable { onClick() }
            .padding(horizontal = 11.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text,
            style = MaterialTheme.typography.labelLarge,
            color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
        )
        count?.let {
            Spacer(Modifier.width(5.dp))
            Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** Горизонтальная лента чипов. */
@Composable
fun GlassChipRow(content: @Composable () -> Unit) {
    Row(
        Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 6.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) { content() }
}

/** Тег уровня: CRITICAL / HIGH / MEDIUM / LOW / INFO или произвольный. */
@Composable
fun GlassTag(text: String, severity: Severity? = null, color: Color? = null) {
    val tokens = glassTokens
    val bg = when (severity) {
        Severity.CRITICAL -> tokens.riskCriticalBg
        Severity.HIGH -> tokens.riskHighBg
        Severity.MEDIUM -> tokens.riskMediumBg
        Severity.LOW -> tokens.riskLowBg
        Severity.INFO -> tokens.riskInfoBg
        null -> MaterialTheme.colorScheme.surfaceContainerHigh
    }
    val fg = severity?.let { severityColor(it) } ?: color ?: MaterialTheme.colorScheme.onSurfaceVariant
    Box(
        Modifier
            .clip(RoundedCornerShape(4.dp))
            .background(bg)
            .padding(horizontal = 6.dp, vertical = 2.dp)
    ) {
        Text(
            text.uppercase(),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.6.sp,
            color = fg
        )
    }
}

@Composable
fun severityColor(severity: Severity): Color {
    val tokens = glassTokens
    return when (severity) {
        Severity.CRITICAL -> tokens.riskCritical
        Severity.HIGH -> tokens.riskHigh
        Severity.MEDIUM -> tokens.riskMedium
        Severity.LOW -> tokens.riskLow
        Severity.INFO -> tokens.riskInfo
    }
}

/** Таблица «ключ — значение» в стиле инспектора. */
@Composable
fun GlassKV(key: String, value: String, mono: Boolean = true) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 8.dp)) {
        Text(
            key,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(0.9f)
        )
        Text(
            value,
            style = if (mono) MonoStyle else MaterialTheme.typography.bodyMedium,
            fontSize = 12.sp,
            modifier = Modifier.weight(1.1f),
            textAlign = androidx.compose.ui.text.style.TextAlign.End
        )
    }
}

/** Раскрывающаяся карточка находки: цветная полоса-уровень, доказательства, рекомендация. */
@Composable
fun GlassFindingCard(
    title: String,
    detail: String,
    severity: Severity,
    source: String,
    evidence: List<String>,
    recommendation: String?
) {
    var open by remember { mutableStateOf(false) }
    val tokens = glassTokens
    Column(
        Modifier
            .fillMaxWidth()
            .clickable { open = !open }
            .padding(vertical = 11.dp)
    ) {
        Row(Modifier.padding(horizontal = 14.dp)) {
            Box(
                Modifier
                    .width(3.dp)
                    .height(34.dp)
                    .clip(RoundedCornerShape(2.dp))
                    .background(severityColor(severity))
            )
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                Text(
                    detail,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = if (open) 20 else 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(top = 2.dp)
                )
            }
            Spacer(Modifier.width(8.dp))
            GlassTag(severity.label, severity)
            Icon(
                if (open) Icons.Filled.KeyboardArrowUp else Icons.Filled.KeyboardArrowDown,
                null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(18.dp)
            )
        }
        AnimatedVisibility(visible = open) {
            Column(Modifier.padding(start = 27.dp, end = 14.dp, top = 8.dp)) {
                if (evidence.isNotEmpty()) {
                    Text(
                        "ГДЕ",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 1.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    evidence.take(10).forEach {
                        Text(it, style = MonoStyle, fontSize = 11.sp, modifier = Modifier.padding(top = 2.dp))
                    }
                }
                recommendation?.let {
                    Text(
                        "ЧТО ДЕЛАТЬ",
                        style = MaterialTheme.typography.labelSmall,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 1.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 10.dp)
                    )
                    Text(it, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 2.dp))
                }
                Text(
                    source,
                    style = MaterialTheme.typography.labelSmall,
                    color = tokens.riskInfo,
                    modifier = Modifier.padding(top = 8.dp)
                )
            }
        }
    }
}

/** Блок кода с нумерацией строк. */
@Composable
fun GlassCodeBlock(
    code: String,
    modifier: Modifier = Modifier,
    maxHeight: Int = 340
) {
    val tokens = glassTokens
    val lines = remember(code) { code.lines() }
    Box(
        modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(tokens.codeBackground)
    ) {
        androidx.compose.foundation.lazy.LazyColumn(
            Modifier.heightIn(max = maxHeight.dp).padding(vertical = 10.dp)
        ) {
            items(lines.size) { index ->
                Row {
                    Text(
                        "${index + 1}",
                        style = MonoStyle,
                        fontSize = 11.sp,
                        color = tokens.codeDim,
                        textAlign = androidx.compose.ui.text.style.TextAlign.End,
                        modifier = Modifier.width(30.dp)
                    )
                    Spacer(Modifier.width(10.dp))
                    Text(lines[index], style = MonoStyle, fontSize = 11.5.sp, color = tokens.codeText)
                }
            }
        }
    }
}

/** Тонкий индикатор прогресса. */
@Composable
fun GlassProgress(progress: Float, color: Color = MaterialTheme.colorScheme.primary, height: Int = 4) {
    val tokens = glassTokens
    Box(
        Modifier
            .fillMaxWidth()
            .height(height.dp)
            .clip(RoundedCornerShape(height.dp))
            .background(tokens.hairline)
    ) {
        Box(
            Modifier
                .fillMaxWidth(progress.coerceIn(0f, 1f))
                .height(height.dp)
                .clip(RoundedCornerShape(height.dp))
                .background(color)
        )
    }
}

/** Пустое состояние. */
@Composable
fun GlassEmpty(icon: ImageVector, title: String, text: String) {
    Column(
        Modifier.fillMaxWidth().padding(horizontal = 32.dp, vertical = 40.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Icon(icon, null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(26.dp))
        Spacer(Modifier.height(10.dp))
        Text(title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
        Spacer(Modifier.height(4.dp))
        Text(
            text,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = androidx.compose.ui.text.style.TextAlign.Center
        )
    }
}

/** Сетка ключевых чисел под хедером пакета. */
@Composable
fun GlassStatStrip(items: List<Pair<String, String>>) {
    val tokens = glassTokens
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .border(1.dp, tokens.hairline, RoundedCornerShape(10.dp))
            .background(MaterialTheme.colorScheme.surface)
    ) {
        items.forEachIndexed { index, (value, label) ->
            Column(
                Modifier.weight(1f).padding(vertical = 10.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Text(value, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                Text(
                    label.uppercase(),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    letterSpacing = 0.8.sp
                )
            }
            if (index != items.lastIndex) {
                Box(
                    Modifier
                        .width(1.dp)
                        .height(30.dp)
                        .background(tokens.hairline)
                )
            }
        }
    }
}
