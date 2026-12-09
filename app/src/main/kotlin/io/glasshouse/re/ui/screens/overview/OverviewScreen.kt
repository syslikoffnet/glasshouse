/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.screens.overview

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.List
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.glasshouse.re.intel.IntelReport
import io.glasshouse.re.intel.Severity
import io.glasshouse.re.ui.components.GlassCard
import io.glasshouse.re.ui.components.GlassTag
import io.glasshouse.re.ui.components.GlassDivider
import io.glasshouse.re.ui.components.GlassProgress
import io.glasshouse.re.ui.components.GlassRow
import io.glasshouse.re.ui.components.GlassSection
import io.glasshouse.re.ui.components.GlassStatStrip
import io.glasshouse.re.ui.components.severityColor
import io.glasshouse.re.ui.theme.MonoStyle
import io.glasshouse.re.ui.theme.glassTokens

/**
 * Обзор пакета — стартовый экран после открытия APK.
 *
 * Порядок продиктован вопросами, с которыми приходят: что это за пакет → насколько он
 * опасен → что с ним сейчас происходит → что открыть дальше. Никаких плиток-витрин.
 */
@Composable
fun OverviewScreen(
    report: IntelReport?,
    fileSizeText: String,
    activeTask: DecompileProgress?,
    onOpenIntel: () -> Unit,
    onOpenCode: () -> Unit,
    onOpenManifest: () -> Unit,
    onOpenStrings: () -> Unit,
    onOpenFiles: () -> Unit,
    onOpenBuild: () -> Unit,
    onClosePackage: () -> Unit,
    onCancelTask: () -> Unit,
    onOpenPackagePicker: () -> Unit,
    onOpenHistory: () -> Unit,
    onOpenSign: () -> Unit
) {
    val tokens = glassTokens

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 20.dp)
    ) {
        if (report == null) {
            item {
                Column(Modifier.padding(16.dp)) {
                    GlassCard {
                        Column(Modifier.padding(18.dp)) {
                            Text("Пакет не открыт", style = MaterialTheme.typography.titleLarge)
                            Spacer(Modifier.height(6.dp))
                            Text(
                                "Выберите APK, APKS или XAPK — приложение разберёт архив, прочитает манифест " +
                                    "и посчитает риск. Ничего не устанавливается и не запускается.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            Spacer(Modifier.height(14.dp))
                            Button(onClick = onOpenPackagePicker, modifier = Modifier.fillMaxWidth()) {
                                Icon(Icons.Filled.List, null, Modifier.size(18.dp))
                                Spacer(Modifier.width(8.dp))
                                Text("Открыть пакет")
                            }
                        }
                    }
                    GlassSection("Недавние", action = "история", onAction = onOpenHistory)
                    GlassCard {
                        GlassRow(
                            title = "F-Droid",
                            subtitle = "org.fdroid.fdroid · 16 ноя",
                            trailing = "92",
                            onClick = onOpenHistory,
                            showChevron = true
                        )
                        GlassDivider()
                        GlassRow(
                            title = "Telegram",
                            subtitle = "org.telegram.messenger · 14 ноя",
                            trailing = "67",
                            onClick = onOpenHistory,
                            showChevron = true
                        )
                    }
                }
            }
            return@LazyColumn
        }

        /* ------------------------------------------------ хедер пакета -------- */
        item {
            Row(
                Modifier.fillMaxWidth().padding(start = 16.dp, end = 6.dp, top = 14.dp, bottom = 12.dp),
                verticalAlignment = Alignment.Top
            ) {
                Box(
                    Modifier
                        .size(44.dp)
                        .clip(RoundedCornerShape(11.dp))
                        .background(MaterialTheme.colorScheme.surfaceContainerHigh),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        report.label.firstOrNull()?.uppercase() ?: "?",
                        style = MaterialTheme.typography.titleLarge,
                        fontWeight = FontWeight.SemiBold
                    )
                }
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(
                        report.label.ifBlank { report.packageName },
                        style = MaterialTheme.typography.titleLarge,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Text(
                        report.packageName,
                        style = MonoStyle,
                        fontSize = 11.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                    Spacer(Modifier.height(4.dp))
                    Text(
                        listOf(
                            "${report.versionName} (${report.versionCode})",
                            fileSizeText,
                            "min ${report.minSdk} / target ${report.targetSdk}"
                        ).joinToString("  ·  "),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                IconButton(onClick = onClosePackage) {
                    Icon(Icons.Filled.Close, "Закрыть пакет", Modifier.size(18.dp))
                }
            }
        }

        /* ------------------------------------------------ ключевые числа ------ */
        item {
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassStatStrip(
                    listOf(
                        report.classCount.toString() to "классов",
                        report.dexCount.toString() to "dex",
                        report.nativeLibs.size.toString() to ".so",
                        report.endpoints.size.toString() to "хостов"
                    )
                )
            }
        }

        /* ------------------------------------------------ риск ---------------- */
        item {
            val score = report.riskScore
            val color = when {
                score >= 85 -> tokens.riskLow
                score >= 65 -> tokens.riskMedium
                score >= 40 -> tokens.riskHigh
                else -> tokens.riskCritical
            }
            Column(Modifier.padding(horizontal = 16.dp, vertical = 14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(score.toString(), style = MaterialTheme.typography.displaySmall, color = color)
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(report.verdict, style = MaterialTheme.typography.titleMedium)
                        Text(
                            "${report.findings.size} находок · критичных: ${report.criticalCount + report.highCount}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    if (report.criticalCount > 0) {
                        GlassTag("${report.criticalCount} crit", Severity.CRITICAL)
                    } else {
                        GlassTag("низкий риск", Severity.LOW)
                    }
                }
                Spacer(Modifier.height(9.dp))
                GlassProgress(score / 100f, color)
            }
        }

        item {
            Row(Modifier.padding(horizontal = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = onOpenIntel, modifier = Modifier.weight(1f)) { Text("Отчёт") }
                OutlinedButton(onClick = onOpenCode, modifier = Modifier.weight(1f)) { Text("Код") }
                OutlinedButton(onClick = onOpenBuild, modifier = Modifier.weight(1f)) { Text("Сборка") }
            }
        }

        /* ------------------------------------------------ задачи -------------- */
        activeTask?.let { task ->
            item { GlassSection("Задачи") }
            item {
                Box(Modifier.padding(horizontal = 16.dp)) {
                    GlassCard {
                        Column(Modifier.padding(14.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(task.title, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                                Text(
                                    "${(task.progress * 100).toInt()}%",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                            Spacer(Modifier.height(8.dp))
                            GlassProgress(task.progress)
                            Spacer(Modifier.height(8.dp))
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(
                                    task.status,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    modifier = Modifier.weight(1f)
                                )
                                IconButton(onClick = onCancelTask, modifier = Modifier.size(26.dp)) {
                                    Icon(Icons.Filled.Clear, "Остановить", Modifier.size(16.dp))
                                }
                            }
                        }
                    }
                }
            }
        }

        /* ------------------------------------------------ быстрый доступ ------ */
        item { GlassSection("Пакет") }
        item {
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    GlassRow("Манифест", "XML после декодирования", Icons.Filled.List, onClick = onOpenManifest, showChevron = true)
                    GlassDivider()
                    GlassRow("Строки и ресурсы", "Правка текста и локалей", Icons.Filled.Edit, onClick = onOpenStrings, showChevron = true)
                    GlassDivider()
                    GlassRow("Файлы пакета", "Дерево zip, извлечение", Icons.Filled.List, onClick = onOpenFiles, showChevron = true)
                    GlassDivider()
                    GlassRow("Пересборка и подпись", "apktool → zipalign → apksigner", Icons.Filled.List, onClick = onOpenBuild, showChevron = true)
                }
            }
        }

        /* ------------------------------------------------ подпись ------------- */
        item { GlassSection("Подпись") }
        item {
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    GlassRow(
                        title = report.signature?.subject ?: "Сертификат не найден",
                        subtitle = buildString {
                            val s = report.signature
                            if (s != null) {
                                val schemes = listOfNotNull(
                                    "v1".takeIf { s.schemeV1 }, "v2".takeIf { s.schemeV2 }, "v3".takeIf { s.schemeV3 }
                                ).joinToString("+")
                                append(schemes)
                                s.sha256?.let { append("  ·  ").append(it.take(16)).append("…") }
                            }
                        },
                        icon = Icons.Filled.Info,
                        onClick = onOpenSign,
                        showChevron = true
                    )
                }
            }
        }

        item { Spacer(Modifier.height(10.dp)) }
        item {
            OutlinedButton(
                onClick = onOpenPackagePicker,
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp)
            ) { Text("Открыть другой пакет") }
        }
    }
}

/** Состояние фоновой задачи декомпиляции, которое показывает обзор. */
data class DecompileProgress(
    val title: String,
    val status: String,
    val progress: Float,
    val running: Boolean = true
)
