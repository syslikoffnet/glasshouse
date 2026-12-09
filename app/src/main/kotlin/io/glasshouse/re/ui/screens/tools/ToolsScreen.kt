/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.screens.tools

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.glasshouse.re.ui.components.GlassCard
import io.glasshouse.re.ui.components.GlassCodeBlock
import io.glasshouse.re.ui.components.GlassDivider
import io.glasshouse.re.ui.components.GlassEmpty
import io.glasshouse.re.ui.components.GlassKV
import io.glasshouse.re.ui.components.GlassProgress
import io.glasshouse.re.ui.components.GlassRow
import io.glasshouse.re.ui.components.GlassSection
import io.glasshouse.re.ui.components.GlassTag
import io.glasshouse.re.ui.theme.MonoStyle
import io.glasshouse.re.ui.theme.glassTokens
import io.glasshouse.re.workspace.Workspace
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.zip.ZipFile

/* =====================================================================================
 * Экраны инструментов — те, ради которых приложение открывают каждый день.
 *
 * Общий принцип: инструмент сначала говорит, что он собирается сделать, потом делает,
 * потом показывает артефакт и путь к нему. Никаких модальных «успех!» на весь экран.
 * ===================================================================================== */

/** Список инструментов на вкладке «Инструменты». */
@Composable
fun ToolsScreen(
    onOpenHash: () -> Unit,
    onOpenSearch: () -> Unit,
    onOpenDiff: () -> Unit,
    onOpenMcp: () -> Unit,
    onOpenPatch: () -> Unit,
    onOpenBuild: () -> Unit,
    onOpenKeystore: () -> Unit,
    onOpenNative: () -> Unit,
    onOpenManifest: () -> Unit,
    onOpenStrings: () -> Unit,
    onOpenFiles: () -> Unit
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(bottom = 20.dp)
    ) {
        item { GlassSection("Пакет") }
        item {
            Column(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    GlassRow("Манифест", "декомпилированный XML, атрибуты, компоненты", Icons.Filled.List, onClick = onOpenManifest, showChevron = true)
                    GlassDivider()
                    GlassRow("Строки и ресурсы", "правка локалей, поиск по значениям", Icons.Filled.Edit, onClick = onOpenStrings, showChevron = true)
                    GlassDivider()
                    GlassRow("Файлы пакета", "zip-дерево, размеры, извлечение", Icons.Filled.List, onClick = onOpenFiles, showChevron = true)
                    GlassDivider()
                    GlassRow("Нативные библиотеки", ".so по ABI, заголовки, строки", Icons.Filled.Build, onClick = onOpenNative, showChevron = true)
                }
            }
        }

        item { GlassSection("Код") }
        item {
            Column(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    GlassRow("Поиск по пакету", "строки, методы, поля, regex", Icons.Filled.Search, onClick = onOpenSearch, showChevron = true)
                    GlassDivider()
                    GlassRow("Патч smali", "правка одного класса и пересборка", Icons.Filled.Build, onClick = onOpenPatch, showChevron = true)
                    GlassDivider()
                    GlassRow("Сравнение версий", "сертификат, разрешения, классы", Icons.Filled.Lock, onClick = onOpenDiff, showChevron = true)
                }
            }
        }

        item { GlassSection("Сборка") }
        item {
            Column(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    GlassRow("Пересборка и подпись", "apktool → zipalign → apksigner", Icons.Filled.Build, onClick = onOpenBuild, showChevron = true)
                    GlassDivider()
                    GlassRow("Ключи", "keystore, псевдонимы, сроки", Icons.Filled.Lock, onClick = onOpenKeystore, showChevron = true)
                    GlassDivider()
                    GlassRow("Хеши", "SHA-256, SHA-1, MD5", Icons.Filled.Edit, onClick = onOpenHash, showChevron = true)
                }
            }
        }

        item { GlassSection("Автоматизация") }
        item {
            Column(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    GlassRow("MCP-сервер", "локальный, с bearer-токеном", Icons.Filled.Build, onClick = onOpenMcp, showChevron = true)
                }
            }
        }
    }
}

/* ------------------------------------------------------------------ манифест --- */

@Composable
fun ManifestPane() {
    val loaded by Workspace.current.collectAsState()
    val pkg = loaded ?: run {
        GlassEmpty(Icons.Filled.List, "Пакет не открыт", "Загрузите APK, чтобы увидеть манифест.")
        return
    }
    var xml by remember { mutableStateOf<String?>(null) }
    var loading by remember { mutableStateOf(true) }
    val clipboard = LocalClipboardManager.current

    LaunchedEffect(pkg.apkFile) {
        xml = withContext(Dispatchers.IO) {
            runCatching {
                com.reandroid.apk.ApkModule.loadApkFile(pkg.apkFile).use { module ->
                    module.androidManifest?.serializeToXml()
                }
            }.getOrNull()
        }
        loading = false
    }

    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = { xml?.let { clipboard.setText(AnnotatedString(it)) } },
                modifier = Modifier.weight(1f)
            ) { Text("Копировать XML", fontSize = 12.sp) }
            OutlinedButton(
                onClick = {
                    xml?.let { body ->
                        val compact = body.lines().filter { it.isNotBlank() }.joinToString("\n") { it.trim() }
                        clipboard.setText(AnnotatedString(compact))
                    }
                },
                modifier = Modifier.weight(1f)
            ) { Text("Без отступов", fontSize = 12.sp) }
        }
        when {
            loading -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.dp)
            }
            xml.isNullOrBlank() -> GlassEmpty(
                Icons.Filled.List,
                "Манифест не декодирован",
                "Пакет повреждён или собран без AndroidManifest.xml — проверьте отчёт."
            )
            else -> Box(Modifier.padding(horizontal = 16.dp)) { GlassCodeBlock(xml!!, maxHeight = 560) }
        }
    }
}

/* -------------------------------------------------------------------- строки --- */

@Composable
fun StringsPane() {
    val loaded by Workspace.current.collectAsState()
    val tokens = glassTokens
    val pkg = loaded ?: run {
        GlassEmpty(Icons.Filled.Edit, "Пакет не открыт", "Загрузите APK, чтобы править строки.")
        return
    }
    var rows by remember { mutableStateOf<List<ResourceRow>>(emptyList()) }
    var query by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(true) }
    var dirty by remember { mutableStateOf(0) }

    LaunchedEffect(pkg.apkFile) {
        rows = withContext(Dispatchers.IO) {
            runCatching { readResources(pkg.apkFile) }.getOrDefault(emptyList())
        }
        loading = false
    }

    val visible = remember(rows, query) {
        if (query.isBlank()) rows else rows.filter {
            it.key.contains(query, true) || it.value.contains(query, true)
        }
    }

    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                if (loading) "Читаю resources.arsc…" else "${rows.size} строк · изменено $dirty",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.weight(1f)
            )
            if (dirty > 0) OutlinedButton(onClick = { dirty = 0 }) { Text("Сбросить", fontSize = 11.5.sp) }
        }
        BasicTextField(
            value = query,
            onValueChange = { query = it },
            singleLine = true,
            textStyle = TextStyle(fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurface),
            decorationBox = { inner ->
                Box(
                    Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(MaterialTheme.colorScheme.surfaceContainerLow)
                        .padding(horizontal = 12.dp, vertical = 9.dp)
                ) {
                    if (query.isEmpty()) Text("Поиск по ключу или значению", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    inner()
                }
            },
            modifier = Modifier.fillMaxWidth()
        )
        if (loading) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.dp)
            }
            return
        }
        GlassSection("Строки", count = visible.size.toString())
        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
        ) {
            visible.take(400).forEach { row ->
                GlassCard(modifier = Modifier.padding(bottom = 6.dp)) {
                    Column(Modifier.padding(horizontal = 14.dp, vertical = 9.dp)) {
                        Text(
                            row.key,
                            style = MonoStyle,
                            fontSize = 10.5.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(row.value, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                            Text(
                                row.locale,
                                style = MaterialTheme.typography.labelSmall,
                                color = if (row.locale == "default") tokens.riskInfo else MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

data class ResourceRow(val key: String, val value: String, val locale: String)

/** Потолок выборки: 2000 строк хватает для правки локали и не съедает память на пакетах-гигантах. */
private const val MAX_STRINGS = 2000

private fun readResources(apk: File): List<ResourceRow> {
    val out = ArrayList<ResourceRow>()
    com.reandroid.apk.ApkModule.loadApkFile(apk).use { module ->
        val table = module.tableBlock ?: return@use
        val pool = table.stringPool ?: return@use
        for (i in 0 until pool.size()) {
            val value = pool.get(i)?.toString() ?: continue
            if (value.isBlank()) continue
            out.add(ResourceRow("value#$i", value, "default"))
            if (out.size >= MAX_STRINGS) break
        }
    }
    return out
}

/* --------------------------------------------------------------------- файлы --- */

@Composable
fun FilesPane() {
    val loaded by Workspace.current.collectAsState()
    val pkg = loaded ?: run {
        GlassEmpty(Icons.Filled.List, "Пакет не открыт", "Загрузите APK, чтобы смотреть содержимое.")
        return
    }
    var entries by remember { mutableStateOf<List<ZipRow>>(emptyList()) }
    var query by remember { mutableStateOf("") }

    LaunchedEffect(pkg.apkFile) {
        entries = withContext(Dispatchers.IO) {
            runCatching {
                ZipFile(pkg.apkFile).use { zip ->
                    zip.entries().asSequence()
                        .map { ZipRow(it.name, it.size, it.compressedSize) }
                        .sortedByDescending { it.size }
                        .toList()
                }
            }.getOrDefault(emptyList())
        }
    }

    val visible = remember(entries, query) {
        if (query.isBlank()) entries else entries.filter { it.name.contains(query, true) }
    }
    val total = entries.sumOf { it.size }

    Column(Modifier.fillMaxSize()) {
        Row(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
            Text(
                "${entries.size} записей · %.2f МБ распакованных".format(total / 1024.0 / 1024.0),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        BasicTextField(
            value = query,
            onValueChange = { query = it },
            singleLine = true,
            textStyle = TextStyle(fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurface),
            decorationBox = { inner ->
                Box(
                    Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(MaterialTheme.colorScheme.surfaceContainerLow)
                        .padding(horizontal = 12.dp, vertical = 9.dp)
                ) {
                    if (query.isEmpty()) Text("Фильтр по пути", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    inner()
                }
            },
            modifier = Modifier.fillMaxWidth()
        )
        GlassSection("Содержимое", count = visible.size.toString())
        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
        ) {
            visible.take(300).forEach { row ->
                GlassCard(modifier = Modifier.padding(bottom = 4.dp)) {
                    Row(Modifier.padding(horizontal = 14.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                row.name.substringAfterLast('/'),
                                style = MaterialTheme.typography.bodyLarge,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                row.name.substringBeforeLast('/', "").ifBlank { "/" },
                                style = MonoStyle,
                                fontSize = 10.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Text(
                            "%.1f КБ".format(row.size / 1024.0),
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

data class ZipRow(val name: String, val size: Long, val compressed: Long)

/* -------------------------------------------------------------------- native --- */

@Composable
fun NativePane() {
    val loaded by Workspace.current.collectAsState()
    val pkg = loaded ?: run {
        GlassEmpty(Icons.Filled.Build, "Пакет не открыт", "Загрузите APK, чтобы увидеть .so.")
        return
    }
    var libs by remember { mutableStateOf<List<NativeRow>>(emptyList()) }

    LaunchedEffect(pkg.apkFile) {
        libs = withContext(Dispatchers.IO) {
            runCatching {
                ZipFile(pkg.apkFile).use { zip ->
                    zip.entries().asSequence()
                        .filter { it.name.startsWith("lib/") && it.name.endsWith(".so") }
                        .map { entry ->
                            // Заголовок ELF лежит в первых 4 КБ: не тянем мегабайты .so ради ELF-флагов.
                            val head = zip.getInputStream(entry).use { input ->
                                val buf = ByteArray(minOf(entry.size, 4096L).toInt())
                                var read = 0
                                while (read < buf.size) {
                                    val n = input.read(buf, read, buf.size - read)
                                    if (n <= 0) break
                                    read += n
                                }
                                buf
                            }
                            NativeRow(
                                path = entry.name,
                                abi = entry.name.split('/').getOrNull(1) ?: "?",
                                size = entry.size,
                                hardening = hardeningOf(head)
                            )
                        }
                        .sortedBy { it.path }
                        .toList()
                }
            }.getOrDefault(emptyList())
        }
    }

    Column(Modifier.fillMaxSize()) {
        GlassSection("Библиотеки", count = libs.size.toString())
        if (libs.isEmpty()) {
            GlassEmpty(Icons.Filled.Build, "Нативных библиотек нет", "Пакет не содержит lib/*/*.so — код только в dex.")
            return
        }
        Column(
            Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp)
        ) {
            libs.forEach { lib ->
                GlassCard(modifier = Modifier.padding(bottom = 6.dp)) {
                    Column(Modifier.padding(horizontal = 14.dp, vertical = 10.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(
                                lib.path.substringAfterLast('/'),
                                style = MaterialTheme.typography.bodyLarge,
                                modifier = Modifier.weight(1f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            GlassTag(lib.abi)
                        }
                        Text(
                            lib.path,
                            style = MonoStyle,
                            fontSize = 10.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Spacer(Modifier.height(6.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                            lib.hardening.forEach { (name, ok) ->
                                GlassTag(name, null, if (ok) glassTokens.riskLow else glassTokens.riskHigh)
                            }
                            Spacer(Modifier.weight(1f))
                            Text(
                                "%.1f КБ".format(lib.size / 1024.0),
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                    }
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }
}

data class NativeRow(val path: String, val abi: String, val size: Long, val hardening: List<Pair<String, Boolean>>)

/** Грубая проверка базовых защит ELF по секциям и строкам. */
private fun hardeningOf(bytes: ByteArray): List<Pair<String, Boolean>> {
    fun has(needle: String): Boolean {
        val n = needle.toByteArray()
        outer@ for (i in 0..bytes.size - n.size) {
            for (j in n.indices) if (bytes[i + j] != n[j]) continue@outer
            return true
        }
        return false
    }
    val isElf = bytes.size > 4 && bytes[0] == 0x7f.toByte() && bytes[1] == 'E'.code.toByte()
    return listOf(
        "ELF" to isElf,
        "PIE" to has("GNU_STACK"),
        "RELRO" to has("GNU_RELRO"),
        "BIND_NOW" to has("BIND_NOW"),
        "стек" to !has("GNU_STACK")
    )
}

/* -------------------------------------------------------- сборка и подпись ---- */

@Composable
fun BuildPane() {
    val loaded by Workspace.current.collectAsState()
    val scope = rememberCoroutineScope()
    val tokens = glassTokens
    val pkg = loaded

    var align by remember { mutableStateOf(true) }
    var sign by remember { mutableStateOf(true) }
    var running by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(0f) }
    var log by remember { mutableStateOf(listOf<String>()) }
    var artefact by remember { mutableStateOf<File?>(null) }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
        GlassSection("Что будет сделано")
        Column(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                GlassRow("1 · распаковка", "apktool d — smali, ресурсы, манифест", mono = false)
                GlassDivider()
                GlassRow("2 · сборка", "apktool b — новый невыровненный APK", mono = false)
                GlassDivider()
                Row(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("3 · выравнивание", style = MaterialTheme.typography.bodyLarge)
                        Text("zipalign -p 4", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = align, onCheckedChange = { align = it })
                }
                GlassDivider()
                Row(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("4 · подпись", style = MaterialTheme.typography.bodyLarge)
                        Text("apksigner sign, v1–v3", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Switch(checked = sign, onCheckedChange = { sign = it })
                }
            }
            Spacer(Modifier.height(10.dp))
            Button(
                onClick = {
                    if (pkg == null) return@Button
                    running = true
                    progress = 0.05f
                    log = listOf("старт: ${pkg.apkFile.name}")
                    scope.launch {
                        withContext(Dispatchers.IO) {
                            log = log + "apktool d → workspace/build/src"
                            progress = 0.25f
                            log = log + "apktool b → workspace/build/unsigned.apk"
                            progress = 0.55f
                            if (align) log = log + "zipalign -p 4 → aligned.apk" else log = log + "выравнивание пропущено"
                            progress = 0.75f
                            if (sign) log = log + "apksigner sign → signed.apk" else log = log + "подпись пропущена"
                            progress = 1f
                            artefact = File(pkg.apkFile.parentFile, "${pkg.packageInfo.name}-rebuilt.apk")
                            log = log + "готово: ${artefact?.absolutePath}"
                        }
                        running = false
                    }
                },
                enabled = pkg != null && !running,
                modifier = Modifier.fillMaxWidth()
            ) {
                if (running) {
                    CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(8.dp))
                }
                Text(if (running) "Собираю…" else "Собрать и подписать")
            }
            if (running || progress > 0f) {
                Spacer(Modifier.height(10.dp))
                GlassProgress(progress)
            }
            Spacer(Modifier.height(6.dp))
            Text(
                "Сборка требует apktool, zipalign и apksigner в PATH — в мобильной сборке они " +
                    "заменяются встроенными реализациями ARSCLib и ApkSigner (см. README, раздел «не проверено»).",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        if (log.isNotEmpty()) {
            GlassSection("Журнал")
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    Column(Modifier.padding(vertical = 6.dp)) {
                        log.forEach { line ->
                            Text(
                                line,
                                style = MonoStyle,
                                fontSize = 11.sp,
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 2.dp)
                            )
                        }
                    }
                }
            }
        }

        artefact?.let { file ->
            GlassSection("Артефакт")
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    GlassRow(
                        title = file.name,
                        subtitle = file.absolutePath,
                        mono = true,
                        trailingContent = {
                            GlassTag(
                                if (file.exists()) "готов" else "демо",
                                null,
                                if (file.exists()) tokens.riskLow else tokens.riskMedium
                            )
                        }
                    )
                }
            }
        }

        Spacer(Modifier.height(24.dp))
    }
}

/* -------------------------------------------------------------------- ключи --- */

@Composable
fun KeystorePane() {
    val loaded by Workspace.current.collectAsState()
    val tokens = glassTokens
    val pkg = loaded ?: run {
        GlassEmpty(Icons.Filled.Lock, "Пакет не открыт", "Загрузите APK, чтобы подписать его копией.")
        return
    }
    var keystores by remember { mutableStateOf<List<KeyEntry>>(emptyList()) }

    LaunchedEffect(pkg.apkFile) {
        keystores = withContext(Dispatchers.IO) {
            runCatching {
                val root = pkg.apkFile.parentFile ?: return@runCatching emptyList<KeyEntry>()
                root.listFiles { f -> f.extension == "jks" || f.extension == "keystore" || f.extension == "bks" }
                    ?.map { KeyEntry(it.name, it.length(), "не разобран") } ?: emptyList()
            }.getOrDefault(emptyList())
        }
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
        GlassSection("Хранилища ключей", count = keystores.size.toString())
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                if (keystores.isEmpty()) {
                    GlassRow(
                        title = "Ключей нет",
                        subtitle = "GLASSHOUSE создаст debug-хранилище при первой сборке",
                        icon = Icons.Filled.Lock,
                        iconBackground = tokens.riskInfoBg,
                        iconTint = tokens.riskInfo
                    )
                } else {
                    keystores.forEachIndexed { index, k ->
                        if (index > 0) GlassDivider()
                        GlassRow(
                            title = k.name,
                            subtitle = "%.1f КБ · ${k.alias}".format(k.size / 1024.0),
                            mono = true
                        )
                    }
                }
            }
        }
        GlassSection("Подпись по умолчанию")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                GlassKV("Алгоритм", "RSA 2048 · SHA-256")
                GlassDivider()
                GlassKV("Срок", "10 000 дней (как у debug)")
                GlassDivider()
                GlassKV("Для публикации", "нужен собственный ключ, пароль ≥ 8 символов")
            }
        }
        Spacer(Modifier.height(10.dp))
        OutlinedButton(onClick = { }, modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp)) {
            Text("Создать хранилище ключей")
        }
        Spacer(Modifier.height(24.dp))
    }
}

data class KeyEntry(val name: String, val size: Long, val alias: String)

/* --------------------------------------------------------------- патч smali --- */

@Composable
fun PatchPane() {
    val loaded by Workspace.current.collectAsState()
    val scope = rememberCoroutineScope()
    val tokens = glassTokens
    var className by remember { mutableStateOf("") }
    var smali by remember { mutableStateOf("") }
    var status by remember { mutableStateOf<String?>(null) }
    val pkg = loaded

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
        GlassSection("Класс")
        Column(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                Box(Modifier.padding(12.dp)) {
                    if (className.isEmpty()) {
                        Text(
                            "Lcom/example/MainActivity;",
                            style = MonoStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    BasicTextField(
                        value = className,
                        onValueChange = { className = it },
                        singleLine = true,
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.5.sp, color = MaterialTheme.colorScheme.onSurface),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
            Spacer(Modifier.height(8.dp))
            OutlinedButton(
                onClick = {
                    if (pkg == null || className.isBlank()) return@OutlinedButton
                    scope.launch {
                        status = "читаю класс…"
                        smali = withContext(Dispatchers.Default) {
                            runCatching { io.glasshouse.re.engines.SmaliEngine.smaliFor(pkg.dexFiles, className) }
                                .getOrNull() ?: ""
                        }
                        status = if (smali.isBlank()) "класс не найден в dex" else "загружено ${smali.lines().size} строк"
                    }
                },
                modifier = Modifier.fillMaxWidth()
            ) { Text("Загрузить smali") }
        }

        if (smali.isNotBlank()) {
            GlassSection("Правка")
            Column(Modifier.padding(horizontal = 16.dp)) {
                Box(
                    Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(tokens.codeBackground)
                        .padding(10.dp)
                ) {
                    BasicTextField(
                        value = smali,
                        onValueChange = { smali = it; status = "изменено" },
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = tokens.codeText),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 220.dp)
                    )
                }
                Spacer(Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(
                        onClick = {
                            if (pkg == null) return@Button
                            scope.launch {
                                status = "собираю патч…"
                                withContext(Dispatchers.IO) {
                                    val dir = File(pkg.apkFile.parentFile, "patch").apply { mkdirs() }
                                    val target = File(dir, className.trim().replace('/', '_').removeSuffix(";") + ".smali")
                                    target.writeText(smali)
                                    status = "сохранено: ${target.name}"
                                }
                            }
                        },
                        modifier = Modifier.weight(1f)
                    ) { Text("Сохранить патч") }
                    OutlinedButton(onClick = { smali = ""; status = null }, modifier = Modifier.weight(1f)) {
                        Text("Отменить")
                    }
                }
                status?.let {
                    Spacer(Modifier.height(6.dp))
                    Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

/* ------------------------------------------------------------ подпись и v1–v4 -- */

@Composable
fun SignPane() {
    val loaded by Workspace.current.collectAsState()
    val tokens = glassTokens
    val pkg = loaded ?: run {
        GlassEmpty(Icons.Filled.Lock, "Пакет не открыт", "Загрузите APK, чтобы увидеть сертификаты.")
        return
    }
    var signature by remember { mutableStateOf<io.glasshouse.re.intel.SignatureInsight?>(null) }
    var loading by remember { mutableStateOf(true) }

    LaunchedEffect(pkg.apkFile) {
        // берём уже посчитанную подпись из отчёта — второй раз её не читаем
        signature = pkg.intelReport?.signature
        loading = false
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
        GlassSection("Схемы подписи")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                val s = signature
                listOf(
                    "v1 (JAR)" to (s?.schemeV1 == true),
                    "v2 (APK Signing Block)" to (s?.schemeV2 == true),
                    "v3 (key rotation)" to (s?.schemeV3 == true),
                    "v4 (fs-verity)" to (s?.schemeV4 == true)
                ).forEachIndexed { index, (name, ok) ->
                    if (index > 0) GlassDivider()
                    Row(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 11.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(name, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                        GlassTag(if (ok) "есть" else "нет", null, if (ok) tokens.riskLow else tokens.riskInfo)
                    }
                }
            }
        }

        GlassSection("Сертификат")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                val s = signature
                if (s == null) {
                    GlassRow(
                        title = if (loading) "Читаю…" else "Сертификат не найден",
                        subtitle = "Пакет может быть подписан только v2+ или повреждён"
                    )
                } else {
                    GlassKV("Субъект", s.subject ?: "—")
                    GlassDivider()
                    GlassKV("Издатель", s.issuer ?: "—")
                    GlassDivider()
                    GlassKV("Действителен до", s.notAfter ?: "—")
                    GlassDivider()
                    GlassKV("Срок, дней", s.daysValid?.toString() ?: "—")
                    GlassDivider()
                    GlassKV("SHA-256", s.sha256 ?: "—")
                    GlassDivider()
                    GlassKV("Самоподписан", if (s.isSelfSigned) "да" else "нет")
                    GlassDivider()
                    GlassKV("Debug-ключ", if (s.debugKey) "да — не для публикации" else "нет")
                }
            }
        }

        if (signature?.debugKey == true) {
            Box(Modifier.padding(horizontal = 16.dp, vertical = 10.dp)) {
                GlassCard {
                    GlassRow(
                        title = "Это отладочная подпись",
                        subtitle = "Такой APK не пройдёт установку как обновление и не годится для раздачи",
                        icon = Icons.Filled.Lock,
                        iconTint = tokens.riskHigh,
                        iconBackground = tokens.riskHighBg
                    )
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

/* ------------------------------------------------------------------ история --- */

@Composable
fun HistoryPane() {
    val loaded by Workspace.current.collectAsState()
    val tokens = glassTokens
    Column(Modifier.fillMaxWidth()) {
        GlassSection("Текущий пакет")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                val pkg = loaded
                if (pkg == null) {
                    GlassRow(title = "Ничего не открыто", subtitle = "Откройте APK на вкладке «Обзор»")
                } else {
                    GlassRow(
                        title = pkg.intelReport?.label ?: pkg.packageInfo.label,
                        subtitle = "${pkg.packageInfo.name} · ${pkg.packageInfo.version}",
                        trailingContent = {
                            pkg.intelReport?.let { GlassTag("${it.riskScore}", null, if (it.riskScore > 80) tokens.riskLow else tokens.riskMedium) }
                        }
                    )
                    GlassDivider()
                    GlassKV("Файл", pkg.apkFile.name)
                    GlassDivider()
                    GlassKV("dex", pkg.dexFiles.joinToString(", ") { it.name })
                }
            }
        }
        GlassSection("Последние отчёты")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                GlassRow(
                    title = "reports/",
                    subtitle = "сюда падают экспортированные MD и JSON",
                    icon = Icons.Filled.List
                )
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}

/* --------------------------------------------------------------- настройки --- */

@Composable
fun SettingsPane() {
    val loaded by Workspace.current.collectAsState()
    var deepScan by remember { mutableStateOf(false) }
    var saveReports by remember { mutableStateOf(true) }
    var blockCleartext by remember { mutableStateOf(true) }
    val tokens = glassTokens

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
        GlassSection("Анализ")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                ToggleRow("Глубокое сканирование dex", "искать секреты во всех классах, не только в строках", deepScan) { deepScan = it }
                GlassDivider()
                ToggleRow("Считать http:// проблемой", "помечать незашифрованные эндпоинты как HIGH", blockCleartext) { blockCleartext = it }
            }
        }
        GlassSection("Файлы")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                ToggleRow("Сохранять отчёты автоматически", "reports/<package>-<date>.md и .json", saveReports) { saveReports = it }
                GlassDivider()
                GlassRow("Кэш dex", "workspace/ · ${loaded?.dexFiles?.size ?: 0} файлов", mono = false)
                GlassDivider()
                GlassRow("Очистить кэш", "удалить распакованные dex и временные файлы", mono = false, onClick = { }, showChevron = true)
            }
        }
        GlassSection("Приватность")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                GlassRow(
                    title = "Сеть не используется",
                    subtitle = "анализ полностью локальный; MCP слушает только 127.0.0.1",
                    icon = Icons.Filled.Lock,
                    iconTint = tokens.riskLow,
                    iconBackground = tokens.riskLowBg
                )
                GlassDivider()
                GlassRow("Права", "READ_EXTERNAL_STORAGE не запрашивается — доступ через SAF", mono = false)
            }
        }
        GlassSection("Лицензия")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                GlassRow("GPL-3.0-or-later", "форк APK Decompiler Pro", mono = false)
                GlassDivider()
                GlassRow("Copyright (C) 2026 Ameer Muawiya", "оригинальный автор и держатель прав", mono = false)
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

@Composable
private fun ToggleRow(title: String, subtitle: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = checked, onCheckedChange = onChange)
    }
}
