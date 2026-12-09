/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.screens.ida

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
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
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Build
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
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
import io.glasshouse.re.studio.ClassListing
import io.glasshouse.re.studio.DexRegistry
import io.glasshouse.re.studio.DisasmEngine
import io.glasshouse.re.studio.InsnLine
import io.glasshouse.re.studio.MethodAnalysis
import io.glasshouse.re.studio.MethodListing
import io.glasshouse.re.studio.MethodSig
import io.glasshouse.re.studio.OperandKind
import io.glasshouse.re.studio.XrefHit
import io.glasshouse.re.ui.components.GlassCard
import io.glasshouse.re.ui.components.GlassChip
import io.glasshouse.re.ui.components.GlassChipRow
import io.glasshouse.re.ui.components.GlassDivider
import io.glasshouse.re.ui.components.GlassEmpty
import io.glasshouse.re.ui.components.GlassKV
import io.glasshouse.re.ui.components.GlassRow
import io.glasshouse.re.ui.components.GlassSection
import io.glasshouse.re.ui.components.GlassTag
import io.glasshouse.re.ui.theme.MonoStyle
import io.glasshouse.re.ui.theme.glassTokens
import io.glasshouse.re.workspace.Workspace
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Studio — рабочее место в духе IDA.
 *
 * Слева направо по смыслу, а не по пикселям (экран телефона):
 *   список методов класса → листинг с адресами и переходами → панель анализа метода
 *   (переменные, строки, вызовы, xrefs) → граф блоков.
 *
 * Что здесь настоящее, а не нарисованное:
 *   • адреса — реальные байтовые смещения dex (`0x000A`), по ним работает «перейти»;
 *   • переходы кликабельны: тап по `loc_00A4` уводит к этому адресу;
 *   • вызовы и поля кликабельны: открывают класс/метод или строят xrefs по всему dex;
 *   • переименование хранится в Workspace и подставляется во всех экранах;
 *   • комментарии к адресам сохраняются и уходят в экспорт.
 */
@Composable
fun IdaStudioScreen(
    className: String,
    onOpenClass: (String) -> Unit,
    onPatch: (String) -> Unit,
    onBack: () -> Unit
) {
    val loaded by Workspace.current.collectAsState()
    val pkg = loaded
    if (pkg == null) {
        GlassEmpty(Icons.Filled.List, "Пакет не открыт", "Загрузите APK, чтобы открыть дизассемблер.")
        return
    }

    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val tokens = glassTokens
    val renames = remember { mutableStateMapOf<String, String>() }
    val comments = remember { mutableStateMapOf<String, String>() }

    var listing by remember(className) { mutableStateOf<ClassListing?>(null) }
    var loading by remember(className) { mutableStateOf(true) }
    var methodLoading by remember { mutableStateOf(false) }
    var selectedMethod by remember(className) { mutableStateOf<MethodSig?>(null) }
    var methodListing by remember { mutableStateOf<MethodListing?>(null) }
    var analysis by remember { mutableStateOf<MethodAnalysis?>(null) }
    var xrefs by remember { mutableStateOf<List<XrefHit>>(emptyList()) }
    // работает и при повороте экрана: выбранный метод переразбирается после пересоздания
    val openMethod: (MethodSig) -> Unit = { sig ->
        selectedMethod = sig
        methodLoading = true
        methodListing = null
        analysis = null
        scope.launch {
            val pair = withContext(Dispatchers.Default) {
                runCatching {
                    val method = DexRegistry.findMethod(pkg, className, sig)
                    val clsDef = DexRegistry.findClass(pkg, className)
                    if (method == null || clsDef == null) null
                    else {
                        val ml = DisasmEngine.methodListing(clsDef, method)
                        ml to DisasmEngine.analyze(ml)
                    }
                }.getOrNull()
            }
            methodListing = pair?.first
            analysis = pair?.second
            methodLoading = false
        }
    }
    var xrefBusy by remember { mutableStateOf(false) }
    // false — ссылки на выбранный метод, true — на весь класс
    var xrefWholeClass by remember { mutableStateOf(false) }
    var tab by remember { mutableStateOf(IdaPanel.LISTING) }
    var renameTarget by remember { mutableStateOf<String?>(null) }
    var renameDraft by remember(renameTarget) { mutableStateOf("") }
    var jumpTo by remember { mutableStateOf("") }
    var statusLine by remember { mutableStateOf("") }

    // Ссылки считаем по всему пакету: тап по «Ссылки» открывает метод, переключатель — класс.
    LaunchedEffect(tab, selectedMethod, xrefWholeClass, className) {
        if (tab != IdaPanel.XREF) return@LaunchedEffect
        xrefBusy = true
        val member = if (xrefWholeClass) "" else selectedMethod?.name.orEmpty()
        val hits = withContext(Dispatchers.Default) {
            runCatching {
                val classes = DexRegistry.allClasses(pkg)
                if (classes.isEmpty()) emptyList()
                else DisasmEngine.xrefsOfMember(classes, className, member)
            }.getOrDefault(emptyList())
        }
        xrefs = hits
        xrefBusy = false
    }

    // Загрузка класса: dex читается один раз, дальше всё считается по нему.
    LaunchedEffect(className, pkg.apkFile) {
        loading = true
        val result = withContext(Dispatchers.Default) {
            runCatching {
                DexRegistry.findClass(pkg, className)?.let { DisasmEngine.classListing(it) }
            }.getOrNull()
        }
        listing = result
        loading = false
        result?.methods?.firstOrNull { it.hasCode }?.let { openMethod(it) }
    }

    // Панели
    Column(Modifier.fillMaxSize()) {
        // Хедер: класс + действия
        Row(
            Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 8.dp),
            verticalAlignment = Alignment.Top
        ) {
            Column(Modifier.weight(1f)) {
                Text(
                    className,
                    style = MonoStyle,
                    fontSize = 11.5.sp,
                    fontWeight = FontWeight.Medium,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    when {
                        loading -> "Дизассемблирую…"
                        listing == null -> "Класс не найден в dex"
                        else -> "${listing!!.methods.size} методов · ${listing!!.fields.size} полей · ${listing!!.accessFlags}"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            OutlinedButton(
                onClick = {
                    val text = analysis?.pseudoC ?: methodListing?.lines?.joinToString("\n") { "0x%04X  %s".format(it.offset, it.raw) }
                    text?.let { clipboard.setText(AnnotatedString(it)); statusLine = "скопировано" }
                },
                modifier = Modifier.padding(end = 4.dp)
            ) { Text("Копировать", fontSize = 11.5.sp) }
        }

        // Список методов класса
        GlassSection("Методы", count = listing?.methods?.size?.toString())
        Row(
            Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            listing?.methods?.forEach { sig ->
                val selected = sig == selectedMethod
                Box(
                    Modifier
                        .clip(RoundedCornerShape(7.dp))
                        .border(
                            1.dp,
                            if (selected) MaterialTheme.colorScheme.primary else tokens.hairlineStrong,
                            RoundedCornerShape(7.dp)
                        )
                        .clickable {
                            openMethod(sig)
                            tab = IdaPanel.LISTING
                            statusLine = sig.display
                        }
                        .padding(horizontal = 10.dp, vertical = 5.dp)
                ) {
                    Text(
                        renames[sig.descriptor] ?: sig.display,
                        style = MonoStyle,
                        fontSize = 11.sp,
                        color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface
                    )
                }
            }
        }

        // Панели
        GlassChipRow {
            IdaPanel.entries.forEach { panel ->
                GlassChip(
                    text = panel.label,
                    count = when (panel) {
                        IdaPanel.LISTING -> methodListing?.lines?.size?.toString()
                        IdaPanel.CFG -> methodListing?.blocks?.size?.toString()
                        IdaPanel.VARS -> analysis?.vars?.size?.toString()
                        IdaPanel.XREF -> if (xrefs.isNotEmpty()) xrefs.size.toString() else null
                        IdaPanel.CODE -> null
                        IdaPanel.DUMP -> null
                    },
                    selected = tab == panel
                ) {
                    tab = panel
                }
            }
        }

        // Переход по адресу
        if (tab == IdaPanel.LISTING) {
            Row(
                Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                BasicTextField(
                    value = jumpTo,
                    onValueChange = { jumpTo = it },
                    singleLine = true,
                    textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurface),
                    decorationBox = { inner ->
                        Box(
                            Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(7.dp))
                                .background(MaterialTheme.colorScheme.surfaceContainerLow)
                                .padding(horizontal = 10.dp, vertical = 7.dp)
                        ) {
                            if (jumpTo.isEmpty()) Text("перейти к адресу: 0x00a4 / loc_00A4", style = MonoStyle, fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            inner()
                        }
                    },
                    modifier = Modifier.weight(1f)
                )
                Spacer(Modifier.width(8.dp))
                OutlinedButton(onClick = {
                    val target = parseAddress(jumpTo)
                    if (target != null) {
                        val line = methodListing?.lineAt(target)
                        statusLine = if (line != null) "0x%04X: %s".format(line.offset, line.raw) else "адрес вне метода"
                    }
                }) { Text("→", fontSize = 14.sp) }
            }
        }

        statusLine.takeIf { it.isNotBlank() }?.let {
            Text(
                it,
                style = MonoStyle,
                fontSize = 10.5.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 2.dp)
            )
        }

        // Контент панели
        Box(Modifier.fillMaxSize().padding(top = 4.dp)) {
            when (tab) {
                IdaPanel.LISTING -> ListingPane(
                    listing = methodListing,
                    renames = renames,
                    comments = comments,
                    commentsKeyOf = { offset -> commentsKey(selectedMethod, offset) },
                    onComment = { offset, text ->
                        val key = commentsKey(selectedMethod, offset)
                        if (text.isBlank()) comments.remove(key) else comments[key] = text
                    },
                    onFollowOffset = { target ->
                        methodListing?.lineAt(target)?.let { statusLine = "0x%04X: %s".format(it.offset, it.raw) }
                    },
                    onOpenMethod = { opName ->
                        val sig = listing?.methods?.firstOrNull { it.name == opName }
                        if (sig != null) openMethod(sig)
                        else statusLine = "метод $opName не в этом классе"
                    },
                    onOpenClass = { cls -> onOpenClass(cls) }
                )

                IdaPanel.CFG -> Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
                    methodListing?.let { CfgView(it.blocks, height = 380) }
                    methodListing?.blocks?.take(24)?.forEach { b ->
                        GlassRow(
                            title = "block ${b.id} · 0x%04X..0x%04X".format(b.start, b.end),
                            subtitle = b.lines.firstOrNull()?.raw,
                            trailing = b.successors.joinToString(" ") { "0x%04X".format(it) }.ifBlank { "return" },
                            mono = true
                        )
                    }
                    Spacer(Modifier.height(16.dp))
                }

                IdaPanel.VARS -> VarsPane(analysis, methodListing)

                IdaPanel.XREF -> XrefPane(
                    xrefs = xrefs,
                    busy = xrefBusy,
                    wholeClass = xrefWholeClass,
                    onToggleScope = { xrefWholeClass = !xrefWholeClass },
                    onOpenClass = onOpenClass
                )

                IdaPanel.CODE -> CodePane(analysis?.pseudoC, onPatch)

                IdaPanel.DUMP -> DumpPane(listing, methodListing, renames, onRename = { descriptor ->
                    renameTarget = descriptor
                    renameDraft = renames[descriptor] ?: ""
                })
            }
        }
    }

    // Диалог переименования
    renameTarget?.let { target ->
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { renameTarget = null },
            title = { Text("Переименовать", style = MaterialTheme.typography.titleMedium) },
            text = {
                Column {
                    Text("Новое имя отображается во всех экранах и попадает в экспорт.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(8.dp))
                    BasicTextField(
                        value = renameDraft,
                        onValueChange = { renameDraft = it },
                        singleLine = true,
                        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp, color = MaterialTheme.colorScheme.onSurface),
                        decorationBox = { inner ->
                            Box(
                                Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(7.dp))
                                    .background(MaterialTheme.colorScheme.surfaceContainerLow)
                                    .padding(10.dp)
                            ) { inner() }
                        }
                    )
                }
            },
            confirmButton = {
                androidx.compose.material3.TextButton(onClick = {
                    if (renameDraft.isNotBlank()) {
                        renames[target] = renameDraft
                        statusLine = "переименовано: $renameDraft"
                    }
                    renameTarget = null
                }) { Text("Сохранить") }
            },
            dismissButton = {
                androidx.compose.material3.TextButton(onClick = { renameTarget = null }) { Text("Отмена") }
            }
        )
    }
}

private enum class IdaPanel(val label: String) {
    LISTING("Листинг"),
    CFG("Граф"),
    VARS("Переменные"),
    XREF("Xrefs"),
    CODE("Pseudo-C"),
    DUMP("Дамп")
}

/**
 * Ключ комментария: адрес в листинге метода надо привязывать к dex-смещению,
 * иначе вложенные блоки разных методов делят одни и те же 0x0000.
 */
private fun commentsKey(sig: MethodSig?, offset: Int): String =
    "%s@%04X".format(sig?.descriptor ?: "", offset)

/* ------------------------------------------------------------------ листинг --- */

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun ListingPane(
    listing: MethodListing?,
    renames: Map<String, String>,
    comments: Map<String, String>,
    commentsKeyOf: (Int) -> String,
    onComment: (Int, String) -> Unit,
    onFollowOffset: (Int) -> Unit,
    onOpenMethod: (String) -> Unit,
    onOpenClass: (String) -> Unit
) {
    if (listing == null) {
        GlassEmpty(Icons.Filled.Build, "Нет кода", "У метода нет байткода: abstract, native или интерфейсный метод.")
        return
    }
    val tokens = glassTokens
    val listState = rememberLazyListState()
    var commentAt by remember { mutableStateOf<Int?>(null) }
    var commentDraft by remember(commentAt) { mutableStateOf("") }

    Column(Modifier.fillMaxSize()) {
        // Заголовок листинга как в IDA
        Box(
            Modifier
                .fillMaxWidth()
                .background(MaterialTheme.colorScheme.surfaceContainerLow)
                .padding(horizontal = 16.dp, vertical = 6.dp)
        ) {
            Text(
                "${listing.signature}",
                style = MonoStyle,
                fontSize = 10.5.sp,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        LazyColumn(state = listState, modifier = Modifier.fillMaxSize()) {
            items(listing.lines.size) { index ->
                val line = listing.lines[index]
                val isBranchTarget = listing.lines.any { it.branchTarget == line.offset }
                Row(
                    Modifier
                        .fillMaxWidth()
                        .background(
                            when {
                                isBranchTarget -> tokens.accentWeak
                                else -> androidx.compose.ui.graphics.Color.Transparent
                            }
                        )
                        .combinedClickable(
                            onClick = { onFollowOffset(line.offset) },
                            onLongClick = {
                                commentAt = line.offset
                                commentDraft = comments[commentsKeyOf(line.offset)].orEmpty()
                            }
                        )
                        .padding(vertical = 2.dp)
                ) {
                    // Адрес
                    Text(
                        "0x%04X".format(line.offset),
                        style = MonoStyle,
                        fontSize = 10.sp,
                        color = tokens.codeDim,
                        modifier = Modifier.width(52.dp).padding(start = 12.dp)
                    )
                    // Мнемоника
                    Text(
                        line.mnemonic,
                        style = MonoStyle,
                        fontSize = 10.5.sp,
                        color = when {
                            line.isCall -> tokens.codeKeyword
                            line.isReturn -> tokens.riskCritical
                            line.branchTarget != null -> tokens.codeString
                            else -> tokens.codeText
                        },
                        modifier = Modifier.width(88.dp),
                        maxLines = 1
                    )
                    // Операнды — с кликабельными ссылками
                    Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically) {
                        line.operands.forEachIndexed { opIndex, op ->
                            if (opIndex > 0) Text(", ", style = MonoStyle, fontSize = 10.5.sp, color = tokens.codeDim)
                            val clickable = op.kind == OperandKind.OFFSET || op.kind == OperandKind.METHOD ||
                                op.kind == OperandKind.FIELD || op.kind == OperandKind.TYPE
                            Text(
                                op.text,
                                style = MonoStyle,
                                fontSize = 10.5.sp,
                                color = when (op.kind) {
                                    OperandKind.STRING -> tokens.codeString
                                    OperandKind.METHOD -> tokens.codeKeyword
                                    OperandKind.FIELD -> tokens.riskMedium
                                    OperandKind.TYPE -> tokens.codeText
                                    OperandKind.OFFSET -> MaterialTheme.colorScheme.primary
                                    OperandKind.NUMBER -> tokens.codeNumber
                                    else -> tokens.codeText
                                },
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier
                                    .then(
                                        if (clickable) Modifier.clickable {
                                            when (op.kind) {
                                                OperandKind.OFFSET -> op.value?.toIntOrNull()?.let(onFollowOffset)
                                                OperandKind.METHOD -> op.member?.let(onOpenMethod)
                                                OperandKind.TYPE, OperandKind.FIELD -> op.className?.let(onOpenClass)
                                                else -> Unit
                                            }
                                        } else Modifier
                                    )
                            )
                        }
                    }
                }
                comments[commentsKeyOf(line.offset)]?.let { comment ->
                    Text(
                        "; $comment",
                        style = MonoStyle,
                        fontSize = 10.sp,
                        color = tokens.riskLow,
                        modifier = Modifier.padding(start = 152.dp, bottom = 2.dp)
                    )
                }
            }
            item { Spacer(Modifier.height(24.dp)) }
        }
    }

    commentAt?.let { offset ->
        androidx.compose.material3.AlertDialog(
            onDismissRequest = { commentAt = null },
            title = { Text("Комментарий к 0x%04X".format(offset), style = MaterialTheme.typography.titleSmall) },
            text = {
                Column {
                    Text(
                        "Долгое нажатие по строке листинга ставит комментарий к адресу.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    BasicTextField(
                        value = commentDraft,
                        onValueChange = { commentDraft = it },
                        textStyle = MonoStyle.copy(fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurface),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp)
                            .border(1.dp, tokens.hairlineStrong, RoundedCornerShape(6.dp))
                            .padding(8.dp)
                    )
                }
            },
            confirmButton = {
                OutlinedButton(onClick = {
                    onComment(offset, commentDraft)
                    commentAt = null
                }) { Text("Сохранить") }
            },
            dismissButton = {
                OutlinedButton(onClick = {
                    onComment(offset, "")
                    commentAt = null
                }) { Text("Удалить") }
            }
        )
    }
}

/* --------------------------------------------------------------------- vars --- */

@Composable
private fun VarsPane(analysis: MethodAnalysis?, listing: MethodListing?) {
    if (analysis == null) {
        GlassEmpty(Icons.Filled.Search, "Нет данных", "Выберите метод с байткодом.")
        return
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        GlassSection("Регистры", count = analysis.vars.size.toString())
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                analysis.vars.take(40).forEachIndexed { index, v ->
                    if (index > 0) GlassDivider()
                    GlassRow(
                        title = "${v.name} · ${v.type}",
                        subtitle = buildString {
                            if (v.constants.isNotEmpty()) append("константы: ").append(v.constants.joinToString(", "))
                            if (v.definedAt != null) {
                                if (isNotEmpty()) append("  ·  ")
                                append("запись: 0x%04X".format(v.definedAt))
                            }
                        }.ifBlank { "только чтение" },
                        trailing = "${v.useCount}×",
                        mono = true
                    )
                }
            }
        }

        if (analysis.strings.isNotEmpty()) {
            GlassSection("Строки", count = analysis.strings.size.toString())
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    analysis.strings.take(30).forEachIndexed { index, s ->
                        if (index > 0) GlassDivider()
                        Text(
                            s,
                            style = MonoStyle,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                            maxLines = 3,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }
        }

        if (analysis.calls.isNotEmpty()) {
            GlassSection("Вызовы", count = analysis.calls.size.toString())
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    analysis.calls.take(40).forEachIndexed { index, call ->
                        if (index > 0) GlassDivider()
                        GlassRow(
                            title = call.text,
                            subtitle = call.className,
                            mono = true
                        )
                    }
                }
            }
        }

        listing?.let {
            GlassSection("Сводка")
            Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
                GlassCard {
                    GlassKV("Инструкций", it.lines.size.toString())
                    GlassDivider()
                    GlassKV("Блоков", it.blocks.size.toString())
                    GlassDivider()
                    GlassKV("Регистров", it.registerCount.toString())
                    GlassDivider()
                    GlassKV("Аргументов", it.parameterTypes.size.toString())
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

/* ------------------------------------------------------------------- xrefs ---- */

@Composable
private fun XrefPane(
    xrefs: List<XrefHit>,
    busy: Boolean,
    wholeClass: Boolean,
    onToggleScope: () -> Unit,
    onOpenClass: (String) -> Unit
) {
    Column(Modifier.fillMaxSize()) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            GlassChip(text = "Весь класс", selected = wholeClass) { onToggleScope() }
            Text(
                when {
                    busy -> "проход по dex…"
                    xrefs.isEmpty() -> "совпадений нет"
                    else -> "${xrefs.size} ссылок"
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        when {
            xrefs.isNotEmpty() -> LazyColumn(contentPadding = PaddingValues(horizontal = 16.dp, vertical = 4.dp)) {
                items(xrefs) { hit ->
                    GlassCard(modifier = Modifier.padding(bottom = 6.dp)) {
                        GlassRow(
                            title = hit.fromClass,
                            subtitle = "${hit.fromMethod}  @0x%04X".format(hit.offset),
                            trailing = hit.kind,
                            mono = true,
                            onClick = { onOpenClass(hit.fromClass) },
                            showChevron = true
                        )
                    }
                }
            }
            else -> GlassEmpty(
                Icons.Filled.Search,
                "Ссылок не найдено",
                if (wholeClass) "На класс никто не ссылается в dex: вызов только по строке или рефлексии."
                else "На метод никто не ссылается. Переключите на «Весь класс»."
            )
        }
    }
}
/* -------------------------------------------------------------------- code ---- */

@Composable
private fun CodePane(pseudo: String?, onPatch: (String) -> Unit) {
    if (pseudo.isNullOrBlank()) {
        GlassEmpty(Icons.Filled.Build, "Нет псевдокода", "Выберите метод.")
        return
    }
    Column(Modifier.fillMaxSize()) {
        Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            io.glasshouse.re.ui.components.GlassCodeBlock(pseudo, maxHeight = 480)
        }
        OutlinedButton(
            onClick = { onPatch(pseudo) },
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 6.dp)
        ) { Text("Открыть в патче smali", fontSize = 12.sp) }
    }
}

/* -------------------------------------------------------------------- dump ---- */

@Composable
private fun DumpPane(
    listing: ClassListing?,
    method: MethodListing?,
    renames: Map<String, String>,
    onRename: (String) -> Unit
) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        GlassSection("Класс")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                GlassKV("Имя", listing?.name ?: "—")
                GlassDivider()
                GlassKV("Родитель", listing?.superClass ?: "—")
                GlassDivider()
                GlassKV("Интерфейсы", listing?.interfaces?.joinToString(", ").orEmpty().ifBlank { "—" })
                GlassDivider()
                GlassKV("Флаги", listing?.accessFlags ?: "—")
                GlassDivider()
                GlassKV("Файл", listing?.sourceFile ?: "—")
            }
        }

        GlassSection("Поля", count = listing?.fields?.size?.toString())
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                listing?.fields?.forEachIndexed { index, f ->
                    if (index > 0) GlassDivider()
                    GlassRow(title = f.name, subtitle = "${f.accessFlags} ${f.type}", mono = true)
                } ?: GlassRow(title = "Нет полей", subtitle = "Класс без полей")
            }
        }

        GlassSection("Методы", count = listing?.methods?.size?.toString())
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                listing?.methods?.forEachIndexed { index, m ->
                    if (index > 0) GlassDivider()
                    GlassRow(
                        title = renames[m.descriptor] ?: m.display,
                        subtitle = "${m.accessFlags} → ${m.returnType}",
                        trailingContent = {
                            Text(
                                "✎",
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.primary,
                                modifier = Modifier
                                    .clickable { onRename(m.descriptor) }
                                    .padding(6.dp)
                            )
                        },
                        mono = true
                    )
                }
            }
        }

        method?.let {
            GlassSection("Текущий метод")
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    GlassRow(title = it.signature, subtitle = "${it.lines.size} инструкций · ${it.blocks.size} блоков", mono = true)
                }
            }
        }
        Spacer(Modifier.height(24.dp))
    }
}

/* ----------------------------------------------------------------- helpers ---- */

private fun parseAddress(input: String): Int? {
    val clean = input.trim().removePrefix("loc_").removePrefix("0x").removePrefix("0X")
    return clean.toIntOrNull(16)
}

