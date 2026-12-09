/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.screens.intel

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
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.glasshouse.re.intel.IntelReport
import io.glasshouse.re.intel.IntelSource
import io.glasshouse.re.intel.Severity
import io.glasshouse.re.ui.components.GlassCard
import io.glasshouse.re.ui.components.GlassChip
import io.glasshouse.re.ui.components.GlassChipRow
import io.glasshouse.re.ui.components.GlassDivider
import io.glasshouse.re.ui.components.GlassEmpty
import io.glasshouse.re.ui.components.GlassFindingCard
import io.glasshouse.re.ui.components.GlassKV
import io.glasshouse.re.ui.components.GlassRow
import io.glasshouse.re.ui.components.GlassSection
import io.glasshouse.re.ui.components.GlassTag
import io.glasshouse.re.ui.components.severityColor
import io.glasshouse.re.ui.theme.MonoStyle
import io.glasshouse.re.ui.theme.glassTokens
import kotlinx.coroutines.launch

/**
 * Отчёт безопасности.
 *
 * Верх — сводка (что за пакет, насколько рискован), дальше — секции в порядке важности:
 * находки с доказательствами, разрешения, сеть, SDK, подпись. Чипы вверху не украшение,
 * а навигация по этим секциям.
 */
@Composable
fun IntelScreen(
    report: IntelReport?,
    onExport: () -> Unit,
    onReanalyse: () -> Unit,
    onOpenPackage: () -> Unit,
    onOpenSign: () -> Unit
) {
    if (report == null) {
        GlassEmpty(
            icon = Icons.Filled.Lock,
            title = "Отчёта пока нет",
            text = "Откройте пакет и запустите анализ: манифест, разрешения, секреты в коде, " +
                "сетевые адреса, трекеры и подпись."
        )
        Box(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
            OutlinedButton(onClick = onOpenPackage, modifier = Modifier.fillMaxWidth()) {
                Text("Открыть пакет")
            }
        }
        return
    }

    val tokens = glassTokens
    val listState = rememberLazyListState()
    val scope = rememberCoroutineScope()

    // Индексы якорей по порядку элементов: сводка(0) → находки(1) → разрешения → сеть → SDK → подпись
    val findingsIndex = 2
    val permsIndex = 3 + report.findings.size
    val netIndex = permsIndex + 2
    val sdkIndex = netIndex + 2

    LazyColumn(
        state = listState,
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 24.dp)
    ) {
        item {
            GlassChipRow {
                GlassChip("Находки", count = report.findings.size.toString(), selected = true) {
                    scope.launch { listState.animateScrollToItem(findingsIndex) }
                }
                GlassChip("Разрешения", count = report.permissions.size.toString()) {
                    scope.launch { listState.animateScrollToItem(permsIndex) }
                }
                GlassChip("Сеть", count = report.endpoints.size.toString()) {
                    scope.launch { listState.animateScrollToItem(netIndex) }
                }
                GlassChip("SDK", count = report.sdks.size.toString()) {
                    scope.launch { listState.animateScrollToItem(sdkIndex) }
                }
                GlassChip("Подпись") { onOpenSign() }
            }
        }

        /* ------------------------------------------------ сводка -------------- */
        item {
            Box(Modifier.padding(horizontal = 16.dp, vertical = 6.dp)) {
                GlassCard {
                    GlassKV("Пакет", report.packageName)
                    GlassDivider()
                    GlassKV("Версия", "${report.versionName} (${report.versionCode})")
                    GlassDivider()
                    GlassKV("SDK", "min ${report.minSdk} · target ${report.targetSdk} · compile ${report.compileSdk}")
                    GlassDivider()
                    GlassKV("Размер / dex", "%.1f МБ · ${report.dexCount}".format(report.fileSizeBytes / 1024.0 / 1024.0))
                    GlassDivider()
                    GlassKV("Классов (оценка)", report.classCount.toString())
                    GlassDivider()
                    GlassKV("Нативные библиотеки", report.abis.joinToString(", ").ifBlank { "нет" })
                    GlassDivider()
                    GlassKV("Подпись", report.signature?.let {
                        listOfNotNull("v1".takeIf { s -> it.schemeV1 }, "v2".takeIf { s -> it.schemeV2 }, "v3".takeIf { s -> it.schemeV3 })
                            .joinToString("+").ifBlank { "нет" }
                    } ?: "нет")
                    GlassDivider()
                    GlassKV("Время анализа", "${report.durationMs} мс")
                }
            }
        }

        /* ------------------------------------------------ находки ------------- */
        item {
            GlassSection(
                "Находки",
                count = report.findings.size.toString(),
                action = "экспорт",
                onAction = onExport
            )
        }
        if (report.findings.isEmpty()) {
            item {
                Box(Modifier.padding(horizontal = 16.dp)) {
                    GlassCard {
                        GlassRow(
                            title = "Замечаний нет",
                            subtitle = "Правила не сработали: манифест, подпись и код выглядят обычно",
                            icon = Icons.Filled.Lock,
                            iconTint = tokens.riskLow,
                            iconBackground = tokens.riskLowBg
                        )
                    }
                }
            }
        } else {
            items(report.findings.size) { index ->
                val finding = report.findings[index]
                Box(Modifier.padding(horizontal = 16.dp)) {
                    GlassCard {
                        GlassFindingCard(
                            title = finding.title,
                            detail = finding.detail,
                            severity = finding.severity,
                            source = sourceLabel(finding.source),
                            evidence = finding.evidence,
                            recommendation = finding.recommendation
                        )
                    }
                }
                Spacer(Modifier.height(8.dp))
            }
        }

        /* ------------------------------------------------ разрешения ---------- */
        item {
            GlassSection("Разрешения", count = report.permissions.size.toString())
        }
        item {
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    if (report.permissions.isEmpty()) {
                        GlassRow(
                            title = "Разрешений не запрашивает",
                            subtitle = "В манифесте нет ни одного uses-permission",
                            icon = Icons.Filled.Lock,
                            iconTint = tokens.riskLow,
                            iconBackground = tokens.riskLowBg
                        )
                    } else {
                        report.permissions.forEachIndexed { index, permission ->
                            if (index > 0) GlassDivider()
                            GlassRow(
                                title = permission.shortName,
                                subtitle = permission.reason,
                                trailingContent = {
                                    val severity = when {
                                        permission.isAbusedByMalware -> Severity.CRITICAL
                                        permission.isDangerous -> Severity.HIGH
                                        permission.isSignature -> Severity.MEDIUM
                                        else -> Severity.INFO
                                    }
                                    GlassTag(permission.level.substringBefore(' '), severity)
                                },
                                mono = true
                            )
                        }
                    }
                }
            }
        }

        /* ------------------------------------------------ сеть ---------------- */
        item {
            GlassSection("Сетевые адреса", count = report.endpoints.size.toString())
        }
        item {
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    if (report.endpoints.isEmpty()) {
                        GlassRow(title = "Адресов не найдено", subtitle = "В строках dex нет URL и доменов")
                    } else {
                        report.endpoints.take(40).forEachIndexed { index, endpoint ->
                            if (index > 0) GlassDivider()
                            Row(
                                Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        endpoint.host,
                                        style = MonoStyle,
                                        fontSize = 12.5.sp,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                    endpoint.flags.firstOrNull()?.let {
                                        Text(
                                            it,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = tokens.riskHigh,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                }
                                Text(
                                    "${endpoint.scheme} · ${endpoint.count}",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (endpoint.scheme == "http") tokens.riskHigh else MaterialTheme.colorScheme.onSurfaceVariant,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                }
            }
        }

        /* ------------------------------------------------ SDK ----------------- */
        item {
            GlassSection("Сторонние SDK", count = report.sdks.size.toString())
        }
        item {
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    if (report.sdks.isEmpty()) {
                        GlassRow(title = "Известных SDK не найдено", subtitle = "Фингерпринты библиотек не сработали")
                    } else {
                        report.sdks.forEachIndexed { index, sdk ->
                            if (index > 0) GlassDivider()
                            GlassRow(
                                title = sdk.name,
                                subtitle = sdk.category + (sdk.note?.let { " · $it" } ?: ""),
                                trailing = sdk.hits.toString()
                            )
                        }
                    }
                }
            }
        }

        /* ------------------------------------------------ секреты ------------- */
        if (report.secrets.isNotEmpty()) {
            item { GlassSection("Секреты в коде", count = report.secrets.size.toString()) }
            item {
                Box(Modifier.padding(horizontal = 16.dp)) {
                    GlassCard {
                        report.secrets.forEachIndexed { index, secret ->
                            if (index > 0) GlassDivider()
                            Row(
                                Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(secret.kind, style = MaterialTheme.typography.bodyLarge)
                                    Text(
                                        secret.masked,
                                        style = MonoStyle,
                                        fontSize = 11.sp,
                                        color = severityColor(secret.severity),
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                                GlassTag(secret.severity.label, secret.severity)
                            }
                        }
                    }
                }
            }
        }

        item {
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(onClick = onReanalyse, modifier = Modifier.weight(1f)) { Text("Перепроверить") }
                OutlinedButton(onClick = onExport, modifier = Modifier.weight(1f)) { Text("Экспорт") }
            }
        }
    }
}

private fun sourceLabel(source: IntelSource): String = when (source) {
    IntelSource.MANIFEST -> "манифест"
    IntelSource.DEX -> "dex"
    IntelSource.NATIVE -> "native"
    IntelSource.SIGNATURE -> "подпись"
    IntelSource.RESOURCES -> "ресурсы"
    IntelSource.HEURISTIC -> "эвристика"
}
