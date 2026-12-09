/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.screens.studio

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.glasshouse.re.engines.SmaliEngine
import io.glasshouse.re.ui.components.GlassCard
import io.glasshouse.re.ui.components.GlassChip
import io.glasshouse.re.ui.components.GlassChipRow
import io.glasshouse.re.ui.components.GlassEmpty
import io.glasshouse.re.ui.components.GlassSection
import io.glasshouse.re.ui.components.GlassTag
import io.glasshouse.re.ui.theme.MonoStyle
import io.glasshouse.re.workspace.Workspace
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Поиск по всему пакету: строки, методы, поля, классы — с regex и регистром.
 *
 * Результат показывает, где именно нашлось: бейдж типа (C/M/F/S), класс и контекст.
 */
@Composable
fun SearchScreen(
    initialQuery: String = "",
    onOpenClass: (String) -> Unit = {}
) {
    val loaded = Workspace.current.value
    if (loaded == null) {
        GlassEmpty(Icons.Filled.Search, "Пакет не открыт", "Загрузите APK на вкладке «Обзор».")
        return
    }

    val scope = rememberCoroutineScope()
    var query by remember { mutableStateOf(initialQuery) }
    var regex by remember { mutableStateOf(false) }
    var caseSensitive by remember { mutableStateOf(false) }
    var inStrings by remember { mutableStateOf(true) }
    var inMethods by remember { mutableStateOf(true) }
    var inFields by remember { mutableStateOf(true) }
    var hits by remember { mutableStateOf<List<SmaliEngine.SearchHit>>(emptyList()) }
    var searching by remember { mutableStateOf(false) }
    var elapsed by remember { mutableStateOf(0L) }
    var error by remember { mutableStateOf<String?>(null) }

    fun run() {
        if (query.isBlank()) return
        searching = true
        error = null
        scope.launch {
            val started = System.currentTimeMillis()
            val result = runCatching {
                withContext(Dispatchers.Default) {
                    SmaliEngine.search(
                        loaded.dexFiles, query,
                        regex = regex,
                        caseSensitive = caseSensitive,
                        inStrings = inStrings,
                        inMethods = inMethods,
                        inFields = inFields,
                        limit = 600
                    )
                }
            }
            elapsed = System.currentTimeMillis() - started
            hits = result.getOrDefault(emptyList())
            error = result.exceptionOrNull()?.message
            searching = false
        }
    }

    Column(Modifier.fillMaxSize()) {
        SearchInput(query) { query = it }

        GlassChipRow {
            GlassChip("строки", selected = inStrings) { inStrings = !inStrings }
            GlassChip("методы", selected = inMethods) { inMethods = !inMethods }
            GlassChip("поля", selected = inFields) { inFields = !inFields }
            GlassChip("regex", selected = regex) { regex = !regex }
            GlassChip("Aa", selected = caseSensitive) { caseSensitive = !caseSensitive }
        }

        Box(Modifier.padding(horizontal = 16.dp, vertical = 4.dp)) {
            Button(onClick = { run() }, modifier = Modifier.fillMaxWidth(), enabled = !searching) {
                if (searching) {
                    CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(8.dp))
                }
                Text(if (searching) "Ищу…" else "Искать во всём пакете")
            }
        }

        error?.let {
            Text(
                it,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp)
            )
        }

        if (hits.isNotEmpty() || elapsed > 0) {
            GlassSection("Результаты", count = "${hits.size} · $elapsed мс")
        }

        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 4.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            items(hits) { hit ->
                GlassCard {
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .clickable { onOpenClass(hit.className) }
                            .padding(horizontal = 14.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        GlassTag(kindLetter(hit.kind))
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text(
                                hit.className,
                                style = MonoStyle,
                                fontSize = 11.5.sp,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                hit.member,
                                style = MaterialTheme.typography.bodySmall,
                                fontWeight = FontWeight.Medium,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(top = 2.dp)
                            )
                            if (hit.kind == "string") {
                                Text(
                                    hit.snippet,
                                    style = MonoStyle,
                                    fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.padding(top = 2.dp)
                                )
                            }
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(
                            "›",
                            style = MaterialTheme.typography.titleLarge,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier
                                .clip(RoundedCornerShape(6.dp))
                                .padding(4.dp)
                        )
                    }
                }
            }
            item { Spacer(Modifier.height(16.dp)) }
        }
    }
}

private fun kindLetter(kind: String): String = when (kind) {
    "class" -> "C"
    "method" -> "M"
    "field" -> "F"
    else -> "S"
}

@Composable
private fun SearchInput(query: String, onChange: (String) -> Unit) {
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
                Text(
                    "Строка, метод, класс или регулярка",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            BasicTextField(
                value = query,
                onValueChange = onChange,
                singleLine = true,
                textStyle = TextStyle(fontSize = 13.5.sp, color = MaterialTheme.colorScheme.onSurface, fontFamily = FontFamily.Default),
                modifier = Modifier.fillMaxWidth()
            )
        }
    }
}
