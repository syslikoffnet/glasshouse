/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.workspace

import android.content.Context
import io.glasshouse.re.data.PackageInfo
import io.glasshouse.re.intel.IntelReport
import io.glasshouse.re.utils.ktx.getAppStorage
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import java.util.zip.ZipFile

/**
 * Single source of truth for the currently opened package, shared by every GLASSHOUSE screen.
 * Keeps the loaded APK, its dex files and the latest intel report in one place.
 */
object Workspace {

    data class Loaded(
        val packageInfo: PackageInfo,
        val apkFile: File,
        val dexFiles: List<File>,
        val intelReport: IntelReport? = null,
        val classes: List<String> = emptyList(),
        val analysed: Boolean = false
    )

    private val _current = MutableStateFlow<Loaded?>(null)
    val current: StateFlow<Loaded?> = _current.asStateFlow()

    private val _busy = MutableStateFlow<String?>(null)
    val busy: StateFlow<String?> = _busy.asStateFlow()

    val report: IntelReport? get() = _current.value?.intelReport

    fun setBusy(message: String?) {
        _busy.value = message
    }

    /**
     * Registers the opened package and extracts its dex files into the app cache so every
     * engine (smali search, call graph, xrefs, on-demand decompile) can work off plain files.
     */
    fun load(context: Context, info: PackageInfo): Loaded? {
        val apk = File(info.filePath)
        if (!apk.exists()) return null
        val dexDir = getAppStorage(context).resolve("workspace/${info.name.ifBlank { "package" }}").apply { mkdirs() }
        val dexFiles = extractDex(apk, dexDir)
        val loaded = Loaded(packageInfo = info, apkFile = apk, dexFiles = dexFiles)
        _current.value = loaded
        return loaded
    }

    fun attachReport(report: IntelReport) {
        _current.value = _current.value?.copy(intelReport = report, analysed = true)
    }

    fun attachClasses(classes: List<String>) {
        _current.value = _current.value?.copy(classes = classes)
    }

    fun clear() {
        io.glasshouse.re.engines.SmaliEngine.clearCache()
        _current.value = null
    }

    private fun extractDex(apk: File, dir: File): List<File> {
        if (apk.extension.equals("dex", true)) return listOf(apk)
        val out = ArrayList<File>()
        runCatching {
            ZipFile(apk).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val e = entries.nextElement()
                    if (e.isDirectory || !e.name.matches(Regex("""classes\d*\.dex"""))) continue
                    val target = File(dir, e.name)
                    if (!target.exists() || target.length() != e.size) {
                        zip.getInputStream(e).use { input -> target.outputStream().use { input.copyTo(it) } }
                    }
                    out.add(target)
                }
            }
        }
        return out
    }
}
