/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.screens.lab

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material.icons.Icons
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.glasshouse.re.mcp.GlasshouseMcpServer
import io.glasshouse.re.ui.components.GlassCard
import io.glasshouse.re.ui.components.GlassDivider
import io.glasshouse.re.ui.components.GlassKV
import io.glasshouse.re.ui.components.GlassRow
import io.glasshouse.re.ui.components.GlassSection
import io.glasshouse.re.ui.components.GlassTag
import io.glasshouse.re.ui.theme.MonoStyle
import io.glasshouse.re.ui.theme.glassTokens

/**
 * Панель MCP-сервера.
 *
 * Нарочно скучная и прозрачная: статус, адрес, отпечаток токена, список инструментов и
 * границы песочницы. Пользователь должен видеть, что наружу ничего не торчит.
 */
@Composable
fun McpScreen(
    server: GlasshouseMcpServer,
    sandboxFiles: List<Pair<String, Long>>,
    onToggle: (Boolean) -> Unit,
    onRefresh: () -> Unit
) {
    val tokens = glassTokens
    val clipboard = LocalClipboardManager.current
    var enabled by remember { mutableStateOf(server.isRunning) }

    LaunchedEffect(server.isRunning) { enabled = server.isRunning }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 20.dp)
    ) {
        item { GlassSection("Сервер") }
        item {
            Column(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    Row(
                        Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(Modifier.weight(1f)) {
                            Text("MCP-сервер", style = MaterialTheme.typography.bodyLarge)
                            Text(
                                if (enabled) "127.0.0.1:${server.port} · слушает" else "остановлен",
                                style = MaterialTheme.typography.bodySmall,
                                color = if (enabled) tokens.riskLow else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = enabled, onCheckedChange = { enabled = it; onToggle(it) })
                    }
                    GlassDivider()
                    GlassKV("Адрес", "http://127.0.0.1:${server.port}/mcp")
                    GlassDivider()
                    GlassKV("Токен (отпечаток)", server.tokenFingerprint())
                    GlassDivider()
                    GlassKV("Песочница", "workspace/ · запись ≤ 256 КБ")
                }
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { clipboard.setText(AnnotatedString(server.bearerToken)) },
                        modifier = Modifier.weight(1f)
                    ) { Text("Копировать токен") }
                    OutlinedButton(
                        onClick = {
                            val snippet = """
                                {
                                  "mcpServers": {
                                    "glasshouse": {
                                      "url": "http://127.0.0.1:${server.port}/mcp",
                                      "headers": { "Authorization": "Bearer ${server.bearerToken}" }
                                    }
                                  }
                                }
                            """.trimIndent()
                            clipboard.setText(AnnotatedString(snippet))
                        },
                        modifier = Modifier.weight(1f)
                    ) { Text("Конфиг") }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    "С ПК: adb forward tcp:${server.port} tcp:${server.port}",
                    style = MonoStyle,
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        item { GlassSection("Инструменты", count = "10") }
        item {
            Column(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    listOf(
                        "list_workspace / read_file" to "файлы песочницы",
                        "write_file" to "≤ 256 КБ, только внутрь workspace",
                        "list_classes / search_dex" to "навигация по dex",
                        "decompile_class / smali_class" to "исходник одного класса",
                        "call_graph / xrefs" to "связи методов",
                        "intel_report" to "JSON-отчёт безопасности"
                    ).forEachIndexed { index, pair ->
                        if (index > 0) GlassDivider()
                        GlassRow(title = pair.first, subtitle = pair.second, mono = true)
                    }
                }
            }
        }

        item { GlassSection("Песочница", count = sandboxFiles.size.toString(), action = "обновить", onAction = onRefresh) }
        item {
            Column(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    if (sandboxFiles.isEmpty()) {
                        GlassRow(title = "Пусто", subtitle = "Сюда попадут файлы, созданные через MCP")
                    } else {
                        sandboxFiles.forEachIndexed { index, (name, size) ->
                            if (index > 0) GlassDivider()
                            GlassRow(
                                title = name,
                                subtitle = "%.1f КБ".format(size / 1024.0),
                                mono = true
                            )
                        }
                    }
                }
                Spacer(Modifier.height(10.dp))
                Text(
                    "Сервер слушает только loopback, требует bearer-токен и проверяет Origin. " +
                        "Любой путь канонизируется и обязан оставаться внутри папки workspace.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}
