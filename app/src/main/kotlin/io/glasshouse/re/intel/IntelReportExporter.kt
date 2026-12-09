/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.intel

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import io.glasshouse.re.utils.ktx.getAppStorage
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Turns an IntelReport into something you can act on outside the app:
 * a Markdown file for humans and a JSON blob for machines (MCP / CI / AI chat).
 */
object IntelReportExporter {

    fun write(context: Context, report: IntelReport, share: Boolean = true): File {
        val dir = getAppStorage(context).resolve("reports").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd-HHmm", Locale.US).format(Date())
        val base = (report.packageName.ifBlank { "package" }).replace(Regex("[^A-Za-z0-9._-]"), "_")
        val md = File(dir, "$base-$stamp.md")
        md.writeText(toMarkdown(report))
        File(dir, "$base-$stamp.json").writeText(IntelReportJson.encode(report))
        if (share) share(context, md)
        return md
    }

    fun toMarkdown(r: IntelReport): String = buildString {
        appendLine("# GLASSHOUSE · отчёт по пакету")
        appendLine()
        appendLine("**${r.label.ifBlank { r.packageName }}** · `${r.packageName}`")
        appendLine()
        appendLine("| | |")
        appendLine("|---|---|")
        appendLine("| Вердикт | **${r.verdict}** (${r.riskScore}/100) |")
        appendLine("| Версия | ${r.versionName} (${r.versionCode}) |")
        appendLine("| SDK | min ${r.minSdk} · target ${r.targetSdk} |")
        appendLine("| Размер | ${"%.1f".format(r.fileSizeBytes / 1024.0 / 1024.0)} МБ |")
        appendLine("| DEX / классов | ${r.dexCount} / ~${r.classCount} |")
        appendLine("| ABI | ${r.abis.joinToString(", ").ifBlank { "—" }} |")
        appendLine("| Найдено | CRIT ${r.criticalCount} · HIGH ${r.highCount} · MED ${r.mediumCount} · LOW ${r.lowCount} |")
        appendLine()

        if (r.findings.isNotEmpty()) {
            appendLine("## Находки")
            r.findings.forEach { f ->
                appendLine("### [${f.severity.label}] ${f.title}")
                appendLine(f.detail)
                if (f.evidence.isNotEmpty()) {
                    appendLine()
                    appendLine("```")
                    f.evidence.forEach { appendLine(it) }
                    appendLine("```")
                }
                f.recommendation?.let { appendLine("**Рекомендация:** $it") }
                appendLine()
            }
        }

        if (r.secrets.isNotEmpty()) {
            appendLine("## Секреты в коде")
            appendLine("| Тип | Значение | Уровень |")
            appendLine("|---|---|---|")
            r.secrets.forEach { appendLine("| ${it.kind} | `${it.masked}` | ${it.severity.label} |") }
            appendLine()
        }

        if (r.permissions.isNotEmpty()) {
            appendLine("## Разрешения")
            appendLine("| Разрешение | Уровень | Пояснение |")
            appendLine("|---|---|---|")
            r.permissions.sortedByDescending { (if (it.isAbusedByMalware) 3 else 0) + (if (it.isDangerous) 2 else 0) + (if (it.isSignature) 1 else 0) }.forEach {
                appendLine("| ${it.shortName} | ${it.level} | ${it.reason} |")
            }
            appendLine()
        }

        if (r.endpoints.isNotEmpty()) {
            appendLine("## Сетевые эндпоинты")
            appendLine("| Хост | Схема | Упоминаний | Флаги |")
            appendLine("|---|---|---|---|")
            r.endpoints.take(40).forEach {
                appendLine("| ${it.host} | ${it.scheme} | ${it.count} | ${it.flags.joinToString(", ").ifBlank { "—" }} |")
            }
            appendLine()
        }

        if (r.sdks.isNotEmpty()) {
            appendLine("## Сторонние SDK")
            r.sdks.forEach { appendLine("- **${it.name}** — ${it.category}${it.note?.let { n -> " ($n)" } ?: ""}, совпадений: ${it.hits}") }
            appendLine()
        }

        r.signature?.let { s ->
            appendLine("## Подпись")
            appendLine("- Схемы: ${listOfNotNull("v1".takeIf { s.schemeV1 }, "v2".takeIf { s.schemeV2 }, "v3".takeIf { s.schemeV3 }).joinToString(" + ").ifBlank { "нет" }}")
            s.subject?.let { appendLine("- Subject: `$it`") }
            s.sha256?.let { appendLine("- SHA-256 сертификата: `$it`") }
            s.notAfter?.let { appendLine("- Действует до: $it") }
            if (s.debugKey) appendLine("- ! подписано debug-ключом")
            appendLine()
        }

        appendLine("---")
        appendLine("Сгенерировано GLASSHOUSE за ${r.durationMs} мс. Статический анализ: приложение не запускалось.")
    }

    private fun share(context: Context, file: File) {
        runCatching {
            val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
            val intent = Intent(Intent.ACTION_SEND).apply {
                type = "text/markdown"
                putExtra(Intent.EXTRA_STREAM, uri)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
            }
            context.startActivity(Intent.createChooser(intent, "Отправить отчёт"))
        }
    }
}

/** Machine-readable form — used by the MCP tool `intel_report`. */
object IntelReportJson {

    fun encode(r: IntelReport): String = JSONObject().apply {
        put("package", r.packageName)
        put("label", r.label)
        put("versionName", r.versionName)
        put("versionCode", r.versionCode)
        put("verdict", r.verdict)
        put("riskScore", r.riskScore)
        put("minSdk", r.minSdk)
        put("targetSdk", r.targetSdk)
        put("sizeBytes", r.fileSizeBytes)
        put("dexCount", r.dexCount)
        put("classCount", r.classCount)
        put("abis", JSONArray(r.abis))
        put("findings", JSONArray().apply {
            r.findings.forEach { f ->
                put(
                    JSONObject()
                        .put("id", f.id)
                        .put("severity", f.severity.label)
                        .put("title", f.title)
                        .put("detail", f.detail)
                        .put("evidence", JSONArray(f.evidence))
                        .put("recommendation", f.recommendation)
                )
            }
        })
        put("secrets", JSONArray().apply {
            r.secrets.forEach {
                put(JSONObject().put("kind", it.kind).put("masked", it.masked).put("severity", it.severity.label))
            }
        })
        put("permissions", JSONArray().apply {
            r.permissions.forEach {
                put(JSONObject().put("name", it.name).put("level", it.level).put("dangerous", it.isDangerous))
            }
        })
        put("endpoints", JSONArray().apply {
            r.endpoints.take(100).forEach {
                put(JSONObject().put("host", it.host).put("scheme", it.scheme).put("count", it.count).put("flags", JSONArray(it.flags)))
            }
        })
        put("sdks", JSONArray().apply {
            r.sdks.forEach { put(JSONObject().put("name", it.name).put("category", it.category).put("hits", it.hits)) }
        })
        r.signature?.let {
            put("signature", JSONObject().put("sha256", it.sha256).put("debug", it.debugKey).put("v2", it.schemeV2).put("v3", it.schemeV3))
        }
    }.toString(2)
}
