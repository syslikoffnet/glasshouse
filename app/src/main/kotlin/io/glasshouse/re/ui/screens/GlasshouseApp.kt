/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.screens

import android.content.Context
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Menu
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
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
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.glasshouse.re.data.PackageInfo
import io.glasshouse.re.engines.OnDemandDecompiler
import io.glasshouse.re.intel.ApkIntelAnalyzer
import io.glasshouse.re.intel.IntelProgress
import io.glasshouse.re.intel.IntelReportExporter
import io.glasshouse.re.mcp.GlasshouseMcpServer
import io.glasshouse.re.ui.components.GlassCard
import io.glasshouse.re.ui.components.GlassDivider
import io.glasshouse.re.ui.components.GlassRow
import io.glasshouse.re.ui.components.GlassSection
import io.glasshouse.re.ui.screens.intel.IntelScreen
import io.glasshouse.re.ui.screens.lab.DiffScreen
import io.glasshouse.re.ui.screens.lab.McpScreen
import io.glasshouse.re.ui.screens.overview.DecompileProgress
import io.glasshouse.re.ui.screens.overview.OverviewScreen
import io.glasshouse.re.ui.screens.studio.ClassBrowserScreen
import io.glasshouse.re.ui.screens.studio.ClassDetailScreen
import io.glasshouse.re.ui.screens.studio.SearchScreen
import io.glasshouse.re.ui.screens.tools.HashScreen
import io.glasshouse.re.ui.screens.tools.BuildPane
import io.glasshouse.re.ui.screens.tools.FilesPane
import io.glasshouse.re.ui.screens.tools.HistoryPane
import io.glasshouse.re.ui.screens.tools.KeystorePane
import io.glasshouse.re.ui.screens.tools.ManifestPane
import io.glasshouse.re.ui.screens.tools.NativePane
import io.glasshouse.re.ui.screens.tools.PatchPane
import io.glasshouse.re.ui.screens.tools.SettingsPane
import io.glasshouse.re.ui.screens.tools.SignPane
import io.glasshouse.re.ui.screens.tools.StringsPane
import io.glasshouse.re.ui.screens.tools.ToolsScreen
import io.glasshouse.re.ui.theme.GlasshouseTheme
import io.glasshouse.re.ui.theme.glassTokens
import io.glasshouse.re.utils.ktx.getAppStorage
import io.glasshouse.re.workspace.Workspace
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

/* ---------------------------------------------------------------- маршруты --- */

/** Вкладки нижней навигации. */
enum class GlassTab(val label: String, val icon: ImageVector) {
    OVERVIEW("Обзор", Icons.Filled.Home),
    INTEL("Отчёт", Icons.Filled.Lock),
    CODE("Код", Icons.Filled.Build),
    TOOLS("Инструменты", Icons.Filled.Build),
    MORE("Ещё", Icons.Filled.Menu)
}

/** Экраны, которые открываются поверх вкладки. */
enum class GlassRoute {
    MANIFEST, STRINGS, FILES, NATIVE, BUILD, KEYSTORE, PATCH, SIGN,
    HASH, SEARCH, MCP, HISTORY, DIFF, SETTINGS
}

/**
 * Корень приложения.
 *
 * Пять вкладок вместо десяти: обзор, отчёт, код, инструменты, ещё. Остальное живёт
 * внутри «Ещё» и внутри самих инструментов. Состояние держим в памяти процесса:
 * закрыл приложение — вернулся к списку пакетов, без «сонной» реставрации экранов.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GlasshouseApp(
    pendingPackage: String? = null,
    onPendingConsumed: () -> Unit = {}
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val loaded by Workspace.current.collectAsState()
    val busy by Workspace.busy.collectAsState()

    var themeMode by remember { mutableStateOf(readTheme(context)) }
    var tab by remember { mutableStateOf(GlassTab.OVERVIEW) }
    var route by remember { mutableStateOf<GlassRoute?>(null) }
    var detailClass by remember { mutableStateOf<String?>(null) }
    var task by remember { mutableStateOf<DecompileProgress?>(null) }
    var classList by remember { mutableStateOf<List<String>>(emptyList()) }
    var classesLoading by remember { mutableStateOf(false) }

    val mcpServer = remember { GlasshouseMcpServer(context, scope) }
    val sandboxRoot = remember { getAppStorage(context).resolve("workspace/sandbox").apply { mkdirs() } }
    val jitCache = remember { getAppStorage(context).resolve("cache/jit").apply { mkdirs() } }

    val pickPackage = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        uri ?: return@rememberLauncherForActivityResult
        scope.launch {
            val info = withContext(Dispatchers.IO) { readPackage(context, uri) } ?: return@launch
            loadPackage(context, info) { task = it }
        }
    }

    LaunchedEffect(pendingPackage) {
        val incoming = pendingPackage ?: return@LaunchedEffect
        scope.launch {
            val info = withContext(Dispatchers.IO) {
                runCatching { readPackage(context, Uri.fromFile(File(incoming))) }.getOrNull()
            }
            if (info != null) loadPackage(context, info) { task = it }
            onPendingConsumed()
        }
    }

    // Список классов для вкладки «Код»: один проход по dex на пакет, в фоне.
    LaunchedEffect(loaded?.apkFile) {
        val pkg = loaded ?: return@LaunchedEffect
        if (pkg.classes.isNotEmpty()) {
            classList = pkg.classes
            return@LaunchedEffect
        }
        classesLoading = true
        val list = withContext(Dispatchers.IO) {
            runCatching {
                OnDemandDecompiler.listClasses(pkg.apkFile, getAppStorage(context).resolve("cache/classes"))
            }.getOrDefault(emptyList())
        }
        classList = list
        if (list.isNotEmpty()) Workspace.attachClasses(list)
        classesLoading = false
    }

    GlasshouseTheme(themeMode = themeMode) {
        Scaffold(
            topBar = {
                TopAppBar(
                    title = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("GLASSHOUSE", style = MaterialTheme.typography.titleLarge, letterSpacing = 1.6.sp)
                            busy?.let {
                                Spacer(Modifier.width(8.dp))
                                Text(
                                    it,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                        }
                    },
                    actions = {
                        if (detailClass == null && route == null) {
                            IconButton(onClick = { tab = GlassTab.MORE }) {
                                Icon(Icons.Filled.Menu, "Ещё", Modifier.size(20.dp))
                            }
                        }
                    },
                    colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background)
                )
            },
            bottomBar = {
                if (detailClass == null && route == null) {
                    GlassBottomBar(tab) { tab = it }
                }
            },
            containerColor = MaterialTheme.colorScheme.background,
            contentWindowInsets = WindowInsets(0.dp)
        ) { padding ->
            Box(
                Modifier
                    .fillMaxSize()
                    .padding(padding)
                    .padding(top = WindowInsets.statusBars.asPaddingValues().calculateTopPadding())
            ) {
                val openDetail = detailClass
                val openRoute = route
                when {
                    openDetail != null -> ClassDetailScreen(
                        className = openDetail,
                        dexFiles = loaded?.dexFiles ?: emptyList(),
                        cacheDir = jitCache,
                        apkFile = loaded?.apkFile ?: File(""),
                        onBack = { detailClass = null },
                        onOpenClass = { detailClass = it },
                        onPatch = {
                            detailClass = null
                            route = GlassRoute.PATCH
                        }
                    )

                    openRoute != null -> RouteScreen(
                        route = openRoute,
                        mcpServer = mcpServer,
                        sandboxRoot = sandboxRoot,
                        onBack = { route = null }
                    )

                    else -> when (tab) {
                        GlassTab.OVERVIEW -> OverviewScreen(
                            report = loaded?.intelReport,
                            fileSizeText = loaded?.let { "%.1f МБ".format(it.apkFile.length() / 1024.0 / 1024.0) } ?: "—",
                            activeTask = task,
                            onOpenIntel = { tab = GlassTab.INTEL },
                            onOpenCode = { tab = GlassTab.CODE },
                            onOpenManifest = { route = GlassRoute.MANIFEST },
                            onOpenStrings = { route = GlassRoute.STRINGS },
                            onOpenFiles = { route = GlassRoute.FILES },
                            onOpenBuild = { route = GlassRoute.BUILD },
                            onClosePackage = { Workspace.clear() },
                            onCancelTask = { task = null },
                            onOpenPackagePicker = { pickPackage.launch(PICKABLE) },
                            onOpenHistory = { route = GlassRoute.HISTORY },
                            onOpenSign = { route = GlassRoute.SIGN }
                        )

                        GlassTab.INTEL -> IntelScreen(
                            report = loaded?.intelReport,
                            onExport = {
                                val report = loaded?.intelReport
                                if (report != null) {
                                    scope.launch { withContext(Dispatchers.IO) { IntelReportExporter.write(context, report) } }
                                }
                            },
                            onReanalyse = {
                                val pkg = loaded
                                if (pkg != null) {
                                    scope.launch {
                                        task = DecompileProgress("Анализ", "манифест, dex, подпись", 0.1f)
                                        val fresh = withContext(Dispatchers.IO) {
                                            ApkIntelAnalyzer.analyze(context, pkg.apkFile) { progress ->
                                                task = DecompileProgress("Анализ", progress.describe(), progress.fraction())
                                            }
                                        }
                                        Workspace.attachReport(fresh)
                                        task = DecompileProgress("Готово", "отчёт пересобран", 1f, running = false)
                                    }
                                }
                            },
                            onOpenPackage = { pickPackage.launch(PICKABLE) },
                            onOpenSign = { route = GlassRoute.SIGN }
                        )

                        GlassTab.CODE -> ClassBrowserScreen(
                            classes = classList,
                            loading = classesLoading,
                            onOpenDetail = { detailClass = it }
                        )

                        GlassTab.TOOLS -> ToolsScreen(
                            onOpenHash = { route = GlassRoute.HASH },
                            onOpenSearch = { route = GlassRoute.SEARCH },
                            onOpenDiff = { route = GlassRoute.DIFF },
                            onOpenMcp = { route = GlassRoute.MCP },
                            onOpenPatch = { route = GlassRoute.PATCH },
                            onOpenBuild = { route = GlassRoute.BUILD },
                            onOpenKeystore = { route = GlassRoute.KEYSTORE },
                            onOpenNative = { route = GlassRoute.NATIVE },
                            onOpenManifest = { route = GlassRoute.MANIFEST },
                            onOpenStrings = { route = GlassRoute.STRINGS },
                            onOpenFiles = { route = GlassRoute.FILES }
                        )

                        GlassTab.MORE -> MoreScreen(
                            themeMode = themeMode,
                            onThemeChange = {
                                themeMode = it
                                writeTheme(context, it)
                            },
                            onOpenRoute = { route = it }
                        )
                    }
                }
            }
        }
    }
}

private val PICKABLE = arrayOf(
    "application/vnd.android.package-archive",
    "application/octet-stream",
    "*/*"
)

/* ------------------------------------------------------------ второй уровень --- */

@Composable
private fun RouteScreen(
    route: GlassRoute,
    mcpServer: GlasshouseMcpServer,
    sandboxRoot: File,
    onBack: () -> Unit
) {
    when (route) {
        GlassRoute.MANIFEST -> SubScreen("Манифест", onBack) { ManifestPane() }
        GlassRoute.STRINGS -> SubScreen("Строки и ресурсы", onBack) { StringsPane() }
        GlassRoute.FILES -> SubScreen("Файлы пакета", onBack) { FilesPane() }
        GlassRoute.NATIVE -> SubScreen("Нативные библиотеки", onBack) { NativePane() }
        GlassRoute.BUILD -> SubScreen("Пересборка и подпись", onBack) { BuildPane() }
        GlassRoute.KEYSTORE -> SubScreen("Ключи", onBack) { KeystorePane() }
        GlassRoute.PATCH -> SubScreen("Патч smali", onBack) { PatchPane() }
        GlassRoute.SIGN -> SubScreen("Подпись и сертификаты", onBack) { SignPane() }
        GlassRoute.HISTORY -> SubScreen("История", onBack) { HistoryPane() }
        GlassRoute.SETTINGS -> SubScreen("Настройки", onBack) { SettingsPane() }
        GlassRoute.HASH -> SubScreen("Хеши", onBack) { HashScreen() }
        GlassRoute.SEARCH -> SubScreen("Поиск по пакету", onBack) { SearchScreen() }
        GlassRoute.DIFF -> SubScreen("Сравнение версий", onBack) { DiffScreen() }
        GlassRoute.MCP -> McpScreen(
            server = mcpServer,
            sandboxFiles = rememberSandbox(sandboxRoot),
            onToggle = { enabled ->
                if (enabled) mcpServer.start(sandboxRoot) else mcpServer.stop()
            },
            onRefresh = { }
        )
    }
}

@Composable
private fun rememberSandbox(root: File): List<Pair<String, Long>> =
    remember(root) {
        root.listFiles()?.map { it.name to it.length() } ?: emptyList()
    }

/** Обёртка экрана второго уровня со строкой возврата. */
@Composable
private fun SubScreen(title: String, onBack: () -> Unit, content: @Composable () -> Unit) {
    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier
                .fillMaxWidth()
                .padding(start = 6.dp, end = 16.dp, top = 2.dp, bottom = 2.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(onClick = onBack) {
                Text("‹", style = MaterialTheme.typography.headlineMedium, color = MaterialTheme.colorScheme.primary)
            }
            Spacer(Modifier.width(4.dp))
            Text(title, style = MaterialTheme.typography.titleMedium)
        }
        content()
    }
}

/* -------------------------------------------------------------------- «Ещё» --- */

@Composable
private fun MoreScreen(
    themeMode: String,
    onThemeChange: (String) -> Unit,
    onOpenRoute: (GlassRoute) -> Unit
) {
    Column(Modifier.fillMaxSize()) {
        GlassSection("Пакет")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                GlassRow("Сравнение версий", "что изменилось между сборками", onClick = { onOpenRoute(GlassRoute.DIFF) }, showChevron = true)
                GlassDivider()
                GlassRow("Подпись и сертификаты", "v1–v4, отпечатки, срок", onClick = { onOpenRoute(GlassRoute.SIGN) }, showChevron = true)
                GlassDivider()
                GlassRow("Нативные библиотеки", ".so по ABI и защитам", onClick = { onOpenRoute(GlassRoute.NATIVE) }, showChevron = true)
                GlassDivider()
                GlassRow("История", "текущий пакет и отчёты", onClick = { onOpenRoute(GlassRoute.HISTORY) }, showChevron = true)
            }
        }

        GlassSection("Лаборатория")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                GlassRow("MCP-сервер", "локальный, с bearer-токеном", onClick = { onOpenRoute(GlassRoute.MCP) }, showChevron = true)
                GlassDivider()
                GlassRow("Поиск по пакету", "строки, методы, поля, regex", onClick = { onOpenRoute(GlassRoute.SEARCH) }, showChevron = true)
                GlassDivider()
                GlassRow("Хеши", "SHA-256, SHA-1, MD5", onClick = { onOpenRoute(GlassRoute.HASH) }, showChevron = true)
            }
        }

        GlassSection("Тема")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                THEMES.forEachIndexed { index, (value, label) ->
                    if (index > 0) GlassDivider()
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .clickable { onThemeChange(value) }
                            .padding(horizontal = 14.dp, vertical = 12.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(label, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
                        if (themeMode == value) {
                            Text("выбрано", style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
                        }
                    }
                }
            }
        }

        GlassSection("О программе")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                GlassRow("GLASSHOUSE", "форк APK Decompiler Pro · GPL-3.0-or-later")
                GlassDivider()
                GlassRow("Автор оригинала", "Ameer Muawiya")
                GlassDivider()
                GlassRow("Настройки", "анализ, кэш, приватность", onClick = { onOpenRoute(GlassRoute.SETTINGS) }, showChevron = true)
            }
        }
        Spacer(Modifier.height(16.dp))
    }
}

/* --------------------------------------------------------------- навигация ---- */

@Composable
private fun GlassBottomBar(current: GlassTab, onSelect: (GlassTab) -> Unit) {
    val tokens = glassTokens
    Column {
        Box(Modifier.fillMaxWidth().height(1.dp).background(tokens.hairline))
        Row(
            Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.background)
                .padding(bottom = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding())
        ) {
            GlassTab.entries.forEach { item ->
                val selected = item == current
                Column(
                    Modifier
                        .weight(1f)
                        .clickable { onSelect(item) }
                        .padding(vertical = 8.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Icon(
                        item.icon,
                        item.label,
                        tint = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(21.dp)
                    )
                    Spacer(Modifier.height(3.dp))
                    Text(
                        item.label,
                        fontSize = 10.sp,
                        fontWeight = if (selected) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

/* ------------------------------------------------------------------ хранение -- */

private const val PREFS = "glasshouse-settings"
private const val KEY_THEME = "theme-mode"

private val THEMES = listOf(
    "system" to "Как в системе",
    "dark" to "Тёмная",
    "light" to "Светлая"
)

private fun readTheme(context: Context): String =
    context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(KEY_THEME, "system") ?: "system"

private fun writeTheme(context: Context, mode: String) {
    context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        .edit().putString(KEY_THEME, mode).apply()
}

/* -------------------------------------------------------------------- загрузка */

private suspend fun readPackage(context: Context, uri: Uri): PackageInfo? {
    val name = uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { "package.apk" } ?: "package.apk"
    return runCatching { PackageInfo.fromUri(context, uri, name) }.getOrNull()
}

private fun IntelProgress.describe(): String = when (this) {
    is IntelProgress.Stage -> name
    is IntelProgress.Message -> text
    is IntelProgress.Done -> "готово"
    is IntelProgress.Failed -> error
}

private fun IntelProgress.fraction(): Float = when (this) {
    is IntelProgress.Stage -> (index.toFloat() / total.coerceAtLeast(1)).coerceIn(0f, 1f)
    is IntelProgress.Done -> 1f
    else -> 0.5f
}

/**
 * Загрузка пакета: регистрация, распаковка dex, анализ. Прогресс уходит в карточку
 * задачи на обзоре — пользователь видит, на какой стадии анализ.
 */
private suspend fun loadPackage(
    context: Context,
    info: PackageInfo,
    onProgress: (DecompileProgress) -> Unit
) {
    onProgress(DecompileProgress("Загрузка", "распаковываю package", 0.05f))
    val pkg = withContext(Dispatchers.IO) { Workspace.load(context, info) }
    if (pkg == null) {
        onProgress(DecompileProgress("Ошибка", "пакет не открылся", 0f, running = false))
        return
    }
    val report = withContext(Dispatchers.IO) {
        ApkIntelAnalyzer.analyze(context, pkg.apkFile) { progress ->
            onProgress(DecompileProgress("Анализ", progress.describe(), 0.1f + progress.fraction() * 0.9f))
        }
    }
    Workspace.attachReport(report)
    onProgress(DecompileProgress("Готово", "отчёт собран", 1f, running = false))
}
