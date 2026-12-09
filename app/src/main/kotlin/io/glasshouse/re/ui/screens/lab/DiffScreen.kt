/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.screens.lab

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.glasshouse.re.lab.ApkDiffer
import io.glasshouse.re.ui.components.GlassCard
import io.glasshouse.re.ui.components.GlassDivider
import io.glasshouse.re.ui.components.GlassRow
import io.glasshouse.re.ui.components.GlassSection
import io.glasshouse.re.ui.components.GlassTag
import io.glasshouse.re.ui.components.GlassKV
import io.glasshouse.re.ui.theme.MonoStyle
import io.glasshouse.re.ui.theme.glassTokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Сравнение двух сборок одного приложения.
 *
 * Первое, что нужно при аудите обновления — совпадает ли сертификат. Поэтому результат
 * начинается с него, и только потом идут разрешения, компоненты и классы.
 */
@Composable
fun DiffScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val tokens = glassTokens

    var left by remember { mutableStateOf<File?>(null) }
    var right by remember { mutableStateOf<File?>(null) }
    var result by remember { mutableStateOf<ApkDiffer.Result?>(null) }
    var running by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }

    val pickA = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        scope.launch {
            left = withContext(Dispatchers.IO) { ApkDiffer.copyToCache(context, uri, "a") }
        }
    }
    val pickB = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        scope.launch {
            right = withContext(Dispatchers.IO) { ApkDiffer.copyToCache(context, uri, "b") }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 20.dp)
    ) {
        item { GlassSection("Сборки") }
        item {
            Column(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    GlassRow(
                        title = left?.name ?: "A · старая сборка",
                        subtitle = left?.let { "%.1f МБ".format(it.length() / 1024.0 / 1024.0) } ?: "файл не выбран",
                        icon = Icons.Filled.List,
                        trailingContent = { OutlinedButton(onClick = { pickA.launch(arrayOf("*/*")) }, modifier = Modifier.padding(start = 8.dp)) { Text("Выбрать", fontSize = 11.5.sp) } }
                    )
                    GlassDivider()
                    GlassRow(
                        title = right?.name ?: "B · новая сборка",
                        subtitle = right?.let { "%.1f МБ".format(it.length() / 1024.0 / 1024.0) } ?: "файл не выбран",
                        icon = Icons.Filled.List,
                        trailingContent = { OutlinedButton(onClick = { pickB.launch(arrayOf("*/*")) }, modifier = Modifier.padding(start = 8.dp)) { Text("Выбрать", fontSize = 11.5.sp) } }
                    )
                }
                Spacer(Modifier.height(10.dp))
                Button(
                    onClick = {
                        val a = left ?: return@Button
                        val b = right ?: return@Button
                        running = true
                        error = null
                        scope.launch {
                            val r = runCatching { withContext(Dispatchers.IO) { ApkDiffer.compare(a, b) } }
                            result = r.getOrNull()
                            error = r.exceptionOrNull()?.message
                            running = false
                        }
                    },
                    enabled = !running && left != null && right != null,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    if (running) {
                        CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
                        Spacer(Modifier.width(8.dp))
                    }
                    Text(if (running) "Сравниваю…" else "Сравнить")
                }
                error?.let {
                    Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 6.dp))
                }
            }
        }

        result?.let { r ->
            item { GlassSection("Подпись") }
            item {
                Column(Modifier.padding(horizontal = 16.dp)) {
                    GlassCard {
                        GlassRow(
                            title = if (r.certificateChanged) "Сертификат изменился" else "Сертификат совпадает",
                            subtitle = buildString {
                                append("A: ").append(r.sha256A?.take(16) ?: "нет").append("…")
                                append("  →  B: ").append(r.sha256B?.take(16) ?: "нет").append("…")
                            },
                            icon = Icons.Filled.Warning,
                            iconTint = if (r.certificateChanged) tokens.riskCritical else tokens.riskLow,
                            iconBackground = if (r.certificateChanged) tokens.riskCriticalBg else tokens.riskLowBg,
                            mono = true
                        )
                    }
                }
            }

            item { GlassSection("Сводка") }
            item {
                Column(Modifier.padding(horizontal = 16.dp)) {
                    GlassCard {
                        GlassKV("Версия A", r.versionA)
                        GlassDivider()
                        GlassKV("Версия B", r.versionB)
                        GlassDivider()
                        GlassKV("Размер A / B", "%.1f / %.1f МБ".format(r.sizeA / 1024.0 / 1024.0, r.sizeB / 1024.0 / 1024.0))
                        GlassDivider()
                        GlassKV("Изменённых записей", r.changedEntries.size.toString())
                        GlassDivider()
                        GlassKV("Добавлено / удалено файлов", "${r.addedEntries.size} / ${r.removedEntries.size}")
                    }
                }
            }

            if (r.permissionsAdded.isNotEmpty() || r.permissionsRemoved.isNotEmpty()) {
                item { GlassSection("Разрешения") }
                item {
                    Column(Modifier.padding(horizontal = 16.dp)) {
                        GlassCard {
                            r.permissionsAdded.forEach {
                                GlassRow(title = it, mono = true, trailingContent = { GlassTag("добавлено", null, tokens.riskHigh) })
                            }
                            r.permissionsRemoved.forEach {
                                GlassRow(title = it, mono = true, trailingContent = { GlassTag("убрано", null, tokens.riskLow) })
                            }
                        }
                    }
                }
            }

            if (r.componentsAdded.isNotEmpty() || r.componentsRemoved.isNotEmpty()) {
                item { GlassSection("Компоненты") }
                item {
                    Column(Modifier.padding(horizontal = 16.dp)) {
                        GlassCard {
                            r.componentsAdded.forEach { GlassRow(title = it, mono = true, trailingContent = { GlassTag("+", null, tokens.riskHigh) }) }
                            r.componentsRemoved.forEach { GlassRow(title = it, mono = true, trailingContent = { GlassTag("−", null, tokens.riskLow) }) }
                        }
                    }
                }
            }

            item { GlassSection("Классы", count = "+${r.classesAdded.size} / −${r.classesRemoved.size}") }
            item {
                Column(Modifier.padding(horizontal = 16.dp)) {
                    GlassCard {
                        r.classesAdded.take(60).forEach { GlassRow(title = it, mono = true, trailingContent = { GlassTag("+", null, tokens.riskLow) }) }
                        r.classesRemoved.take(60).forEach { GlassRow(title = it, mono = true, trailingContent = { GlassTag("−", null, tokens.riskCritical) }) }
                    }
                }
            }

            if (r.changedEntries.isNotEmpty()) {
                item { GlassSection("Изменённые файлы", count = r.changedEntries.size.toString()) }
                item {
                    Column(Modifier.padding(horizontal = 16.dp)) {
                        GlassCard {
                            r.changedEntries.take(80).forEach { GlassRow(title = it, mono = true) }
                        }
                    }
                }
            }
        }
    }
}
