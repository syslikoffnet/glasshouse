/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.screens.studio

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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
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
import io.glasshouse.re.engines.DecompilerRegistry
import io.glasshouse.re.engines.OnDemandDecompiler
import io.glasshouse.re.engines.SmaliEngine
import io.glasshouse.re.ui.components.GlassCard
import io.glasshouse.re.ui.screens.ida.IdaStudioScreen
import io.glasshouse.re.ui.components.GlassChip
import io.glasshouse.re.ui.components.GlassChipRow
import io.glasshouse.re.ui.components.GlassCodeBlock
import io.glasshouse.re.ui.components.GlassDivider
import io.glasshouse.re.ui.components.GlassEmpty
import io.glasshouse.re.ui.components.GlassRow
import io.glasshouse.re.ui.components.GlassSection
import io.glasshouse.re.ui.theme.MonoStyle
import io.glasshouse.re.ui.theme.glassTokens
import io.glasshouse.re.workspace.Workspace
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/**
 * Браузер классов.
 *
 * Список открывается мгновенно из уже распакованных dex, поиск фильтрует по имени.
 * Тап по классу — переход в просмотрщик, где Java/Smali/xrefs/граф переключаются чипами.
 */
@Composable
fun ClassBrowserScreen(
    classes: List<String>,
    loading: Boolean,
    onOpenDetail: (String) -> Unit
) {
    val loaded by Workspace.current.collectAsState()
    if (loaded == null) {
        GlassEmpty(
            icon = Icons.Filled.Search,
            title = "Пакет не открыт",
            text = "Загрузите APK на вкладке «Обзор», чтобы просматривать классы."
        )
        return
    }

    var query by remember { mutableStateOf("") }
    var filter by remember { mutableStateOf(ClassFilter.ALL) }
    Column(Modifier.fillMaxSize()) {
        SearchField(query, loading) { query = it }

        GlassChipRow {
            ClassFilter.entries.forEach { item ->
                GlassChip(
                    text = item.label,
                    count = when (item) {
                        ClassFilter.ALL -> classes.size.toString()
                        ClassFilter.ACTIVITY -> classes.count { it.contains("Activity") }.toString()
                        ClassFilter.SERVICE -> classes.count { it.contains("Service") || it.contains("Receiver") }.toString()
                        ClassFilter.APP -> null
                        ClassFilter.LIB -> null
                    },
                    selected = filter == item
                ) { filter = item }
            }
        }

        val visible = remember(query, classes, filter) {
            val byQuery = if (query.isBlank()) classes
            else classes.filter { it.contains(query, ignoreCase = true) }
            val byFilter = when (filter) {
                ClassFilter.ALL -> byQuery
                ClassFilter.ACTIVITY -> byQuery.filter { it.contains("Activity") }
                ClassFilter.SERVICE -> byQuery.filter { it.contains("Service") || it.contains("Receiver") || it.contains("Provider") }
                ClassFilter.APP -> byQuery.filter { !it.startsWith("android.") && !it.startsWith("androidx.") && !it.startsWith("kotlin") && !it.startsWith("java.") && !it.startsWith("io.reactivex") }
                ClassFilter.LIB -> byQuery.filter { it.startsWith("androidx.") || it.startsWith("okhttp") || it.startsWith("com.google") || it.startsWith("io.reactivex") || it.startsWith("kotlin") }
            }
            byFilter.take(400)
        }

        GlassSection("Классы", count = "показано ${visible.size}")

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 0.dp)
        ) {
            items(visible) { className ->
                GlassCard(modifier = Modifier.padding(bottom = 6.dp)) {
                    GlassRow(
                        title = className.substringAfterLast('.'),
                        subtitle = className.substringBeforeLast('.').ifBlank { "(default package)" },
                        mono = true,
                        onClick = { onOpenDetail(className) },
                        showChevron = true
                    )
                }
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

private enum class ClassFilter(val label: String) {
    ALL("Все"),
    ACTIVITY("Activity"),
    SERVICE("Сервисы"),
    APP("Приложение"),
    LIB("Библиотеки")
}

@Composable
private fun SearchField(query: String, loading: Boolean, onChange: (String) -> Unit) {
    val tokens = glassTokens
    Row(
        Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 10.dp)
            .clip(RoundedCornerShape(8.dp))
            .background(MaterialTheme.colorScheme.surfaceContainerLow)
            .padding(horizontal = 12.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(Icons.Filled.Search, null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(18.dp))
        Spacer(Modifier.width(8.dp))
        Box(Modifier.weight(1f)) {
            if (query.isEmpty()) {
                Text("Поиск класса или метода", style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            BasicTextField(
                value = query,
                onValueChange = onChange,
                singleLine = true,
                textStyle = TextStyle(
                    fontSize = 13.5.sp,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontFamily = FontFamily.Default
                ),
                modifier = Modifier.fillMaxWidth()
            )
        }
        if (loading) {
            CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 1.5.dp, color = tokens.riskInfo)
        } else if (query.isNotEmpty()) {
            IconButton(onClick = { onChange("") }, modifier = Modifier.size(20.dp)) {
                Icon(Icons.Filled.Close, "Очистить", Modifier.size(15.dp))
            }
        }
    }
}

/**
 * Просмотр одного класса: исходник с выбранным движком, smali, ссылки, граф вызовов.
 */
@Composable
fun ClassDetailScreen(
    className: String,
    dexFiles: List<File>,
    cacheDir: File,
    apkFile: File,
    onBack: () -> Unit,
    onOpenClass: (String) -> Unit,
    onPatch: (String) -> Unit
) {
    val clipboard = LocalClipboardManager.current
    val tokens = glassTokens

    var engine by remember(className) { mutableStateOf(DecompilerRegistry.getAllEngines().firstOrNull()?.id ?: "jadx") }
    var tab by remember(className) { mutableStateOf(DetailTab.JAVA) }
    var result by remember(className, engine) { mutableStateOf<OnDemandDecompiler.Result?>(null) }
    var loading by remember(className, engine) { mutableStateOf(true) }
    var xrefs by remember(className) { mutableStateOf<List<SmaliEngine.Xref>>(emptyList()) }
    var graph by remember(className) { mutableStateOf<SmaliEngine.CallGraph?>(null) }

    LaunchedEffect(className, engine) {
        loading = true
        val r = withContext(Dispatchers.IO) {
            OnDemandDecompiler.decompile(apkFile, className, engine, cacheDir)
        }
        result = r
        loading = false
    }

    LaunchedEffect(className) {
        val refs = withContext(Dispatchers.Default) { runCatching { SmaliEngine.xrefs(dexFiles, className) }.getOrDefault(emptyList()) }
        val g = withContext(Dispatchers.Default) { runCatching { SmaliEngine.callGraph(dexFiles, className, depthLimit = 2) }.getOrNull() }
        xrefs = refs
        graph = g
    }

    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 6.dp, top = 12.dp),
            verticalAlignment = Alignment.Top
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    className,
                    style = MonoStyle,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    when {
                        loading -> "Декомпилирую…"
                        result?.javaSource != null -> "${DecompilerRegistry.getEngine(engine)?.name ?: engine} · ${result?.elapsedMs} мс"
                        else -> result?.error ?: "Исходник недоступен — попробуйте другой движок"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = if (result?.javaSource == null && !loading) tokens.riskHigh else MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 3.dp)
                )
            }
            IconButton(onClick = {
                val text = when (tab) {
                    DetailTab.JAVA -> result?.javaSource
                    DetailTab.SMALI -> result?.smaliSource
                    else -> null
                }
                text?.let { clipboard.setText(AnnotatedString(it)) }
            }) { Icon(Icons.Filled.Edit, "Копировать", Modifier.size(18.dp)) }
        }

        GlassChipRow {
            DecompilerRegistry.getAllEngines().forEach { e ->
                GlassChip(e.name, selected = engine == e.id) { engine = e.id }
            }
            GlassChip("smali", selected = engine == "smali") { engine = "smali" }
        }

        GlassChipRow {
            DetailTab.entries.forEach { item ->
                GlassChip(
                    text = item.label,
                    count = if (item == DetailTab.XREF && xrefs.isNotEmpty()) xrefs.size.toString() else null,
                    selected = tab == item
                ) { tab = item }
            }
        }

        when (tab) {
            DetailTab.JAVA -> CodePane(result?.javaSource, loading, "Java-исходник недоступен — выберите CFR или Procyon")
            DetailTab.SMALI -> CodePane(result?.smaliSource, loading, "Smali недоступен")
            DetailTab.DISASM -> IdaStudioScreen(
                className = className,
                onOpenClass = onOpenClass,
                onPatch = { onPatch(className) },
                onBack = { tab = DetailTab.JAVA }
            )
            DetailTab.XREF -> XrefPane(xrefs, onOpenClass)
            DetailTab.GRAPH -> GraphPane(graph)
        }

        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 10.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = {
                    val text = result?.javaSource ?: result?.smaliSource
                    text?.let { clipboard.setText(AnnotatedString(it)) }
                },
                modifier = Modifier.weight(1f)
            ) { Text("Копировать") }
            OutlinedButton(onClick = { onPatch(className) }, modifier = Modifier.weight(1f)) { Text("Патчить") }
        }
    }
}

private enum class DetailTab(val label: String) {
    JAVA("Java"), SMALI("Smali"), DISASM("Дизасм"), XREF("Ссылки"), GRAPH("Граф")
}

@Composable
private fun CodePane(code: String?, loading: Boolean, empty: String) {
    when {
        loading -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
            CircularProgressIndicator(Modifier.size(22.dp), strokeWidth = 2.dp)
        }
        code.isNullOrBlank() -> GlassEmpty(
            icon = Icons.Filled.Search,
            title = "Пусто",
            text = empty
        )
        else -> Box(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
            GlassCodeBlock(code, maxHeight = 520)
        }
    }
}

@Composable
private fun XrefPane(xrefs: List<SmaliEngine.Xref>, onOpenClass: (String) -> Unit) {
    if (xrefs.isEmpty()) {
        GlassEmpty(Icons.Filled.Search, "Ссылок нет", "На класс никто не ссылается в этом пакете.")
        return
    }
    LazyColumn(contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp)) {
        items(xrefs) { xref ->
            GlassCard(modifier = Modifier.padding(bottom = 6.dp)) {
                GlassRow(
                    title = xref.className,
                    subtitle = "${xref.method} — ${xref.detail}",
                    mono = true,
                    onClick = { onOpenClass(xref.className) },
                    showChevron = true
                )
            }
        }
    }
}

@Composable
private fun GraphPane(graph: SmaliEngine.CallGraph?) {
    if (graph == null || graph.nodes.isEmpty()) {
        GlassEmpty(Icons.Filled.Search, "Граф недоступен", "Не удалось построить связи вызовов для этого класса.")
        return
    }
    val tokens = glassTokens
    LazyColumn(contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp)) {
        item {
            GlassCard(modifier = Modifier.padding(bottom = 8.dp)) {
                GlassRow(
                    title = "${graph.nodes.size} узлов · ${graph.edges.size} рёбер",
                    subtitle = "глубина 2, внешние библиотеки помечены ⌁"
                )
            }
        }
        items(graph.nodes) { node ->
            Row(Modifier.fillMaxWidth().padding(start = (node.depth * 14).dp, top = 3.dp, bottom = 3.dp)) {
                Box(
                    Modifier
                        .size(6.dp)
                        .clip(RoundedCornerShape(3.dp))
                        .background(if (node.external) tokens.riskInfo else MaterialTheme.colorScheme.primary)
                        .align(Alignment.CenterVertically)
                )
                Spacer(Modifier.width(8.dp))
                Text(
                    (if (node.external) "⌁ " else "") + node.label,
                    style = MonoStyle,
                    fontSize = 11.5.sp,
                    color = if (node.external) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}
