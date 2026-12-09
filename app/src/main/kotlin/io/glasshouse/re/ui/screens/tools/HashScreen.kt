/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.ui.screens.tools

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.PlayArrow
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
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.glasshouse.re.ui.components.GlassCard
import io.glasshouse.re.ui.components.GlassChip
import io.glasshouse.re.ui.components.GlassChipRow
import io.glasshouse.re.ui.components.GlassDivider
import io.glasshouse.re.ui.components.GlassSection
import io.glasshouse.re.ui.theme.MonoStyle
import io.glasshouse.re.ui.theme.glassTokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.security.MessageDigest

/**
 * Хеши текста и файла.
 *
 * Зачем в реверсе: сверить отпечаток APK с тем, что на сайте раздачи, сравнить сертификат
 * между версиями, проверить, что скачался тот файл. Считается локально, потоково,
 * с прогрессом по большим файлам.
 */
@Composable
fun HashScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val clipboard = LocalClipboardManager.current
    val tokens = glassTokens

    var text by remember { mutableStateOf("") }
    var algo by remember { mutableStateOf(HashAlgo.SHA256) }
    var output by remember { mutableStateOf<HashOutput?>(null) }
    var busy by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(0f) }
    var sourceName by remember { mutableStateOf<String?>(null) }

    val pickFile = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        uri ?: return@rememberLauncherForActivityResult
        busy = true
        progress = 0f
        sourceName = uri.lastPathSegment?.substringAfterLast('/') ?: "файл"
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                digestsOf(context, uri) { fraction -> progress = fraction }
            }
            output = result
            busy = false
        }
    }

    Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState())) {
        GlassSection("Текст")
        Box(Modifier.padding(horizontal = 16.dp)) {
            GlassCard {
                Box(Modifier.padding(12.dp)) {
                    if (text.isEmpty()) {
                        Text(
                            "Вставьте строку или хеш",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    BasicTextField(
                        value = text,
                        onValueChange = { text = it; output = null; sourceName = null },
                        textStyle = TextStyle(
                            fontFamily = FontFamily.Monospace,
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurface
                        ),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 54.dp)
                    )
                }
            }
        }

        GlassSection("Файл")
        Row(Modifier.padding(horizontal = 16.dp)) {
            OutlinedButton(onClick = { pickFile.launch(arrayOf("*/*")) }, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Filled.PlayArrow, null, Modifier.size(16.dp))
                Spacer(Modifier.width(8.dp))
                Text(sourceName ?: "Выбрать файл и посчитать хеши")
            }
        }
        if (busy) {
            Row(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(Modifier.size(14.dp), strokeWidth = 2.dp)
                Spacer(Modifier.width(8.dp))
                Text("Считаю… ${(progress * 100).toInt()}%", style = MaterialTheme.typography.bodySmall)
            }
        }

        GlassChipRow {
            HashAlgo.entries.forEach { item ->
                GlassChip(item.label, selected = algo == item) {
                    algo = item
                    output = null
                }
            }
        }

        // для текста считаем выбранный алгоритм на лету
        val shown: String? = output?.let { it.values[algo] }
            ?: text.takeIf { it.isNotBlank() }?.let { digestOf(algo, it.toByteArray()) }

        if (shown != null) {
            GlassSection("Результат")
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(tokens.codeBackground)
                            .padding(12.dp)
                    ) {
                        Text(
                            shown.uppercase().chunked(32).joinToString("\n"),
                            style = MonoStyle,
                            fontSize = 11.5.sp,
                            color = tokens.codeText
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                    OutlinedButton(
                        onClick = { clipboard.setText(AnnotatedString(shown)) },
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp).padding(bottom = 12.dp)
                    ) {
                        Icon(Icons.Filled.Edit, null, Modifier.size(15.dp))
                        Spacer(Modifier.width(8.dp))
                        Text("Копировать", fontSize = 12.sp)
                    }
                }
            }
        }

        // все три хеша сразу — часто нужно сравнить именно набор
        output?.let { out ->
            GlassSection("Все хеши файла")
            Box(Modifier.padding(horizontal = 16.dp)) {
                GlassCard {
                    HashAlgo.entries.forEachIndexed { index, item ->
                        if (index > 0) GlassDivider()
                        Row(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 9.dp)) {
                            Text(item.label, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.width(74.dp))
                            Text(
                                out.values[item] ?: "—",
                                style = MonoStyle,
                                fontSize = 10.5.sp,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                    GlassDivider()
                    val size = out.sizeBytes
                    Text(
                        "%.2f МБ".format(size / 1024.0 / 1024.0),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(14.dp)
                    )
                }
            }
        }

        Spacer(Modifier.height(24.dp))
    }
}

enum class HashAlgo(val label: String, val jca: String) {
    SHA256("SHA-256", "SHA-256"),
    SHA1("SHA-1", "SHA-1"),
    MD5("MD5", "MD5")
}

data class HashOutput(val values: Map<HashAlgo, String>, val sizeBytes: Long)

private fun digestOf(algo: HashAlgo, bytes: ByteArray): String =
    MessageDigest.getInstance(algo.jca).digest(bytes).joinToString("") { "%02x".format(it) }

/** Потоковый расчёт трёх хешей за один проход по файлу. */
private fun digestsOf(
    context: android.content.Context,
    uri: Uri,
    onProgress: (Float) -> Unit
): HashOutput? {
    return runCatching {
        val md = HashAlgo.entries.associateWith { MessageDigest.getInstance(it.jca) }
        var total = 0L
        var read = 0L
        val length = context.contentResolver.openFileDescriptor(uri, "r")?.use { it.statSize } ?: -1L
        context.contentResolver.openInputStream(uri)?.use { input ->
            val buffer = ByteArray(256 * 1024)
            while (true) {
                val n = input.read(buffer)
                if (n <= 0) break
                md.values.forEach { it.update(buffer, 0, n) }
                read += n
                if (length > 0) onProgress((read.toFloat() / length).coerceIn(0f, 1f))
                total += n
            }
        }
        HashOutput(md.mapValues { it.value.digest().joinToString("") { b -> "%02x".format(b) } }, total)
    }.getOrNull()
}
