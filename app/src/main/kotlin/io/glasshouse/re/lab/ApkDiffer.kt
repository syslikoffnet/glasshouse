/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.lab

import android.content.Context
import android.net.Uri
import com.reandroid.apk.ApkModule
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.zip.ZipFile

/**
 * GLASSHOUSE Lab — binary-level APK comparison.
 *
 * Answers the questions that matter when an "update" arrives:
 *   • is it signed by the same key?
 *   • which permissions/components appeared without a changelog?
 *   • which classes were injected?
 *   • which archive entries were replaced or added?
 */
object ApkDiffer {

    data class Result(
        val versionA: String,
        val versionB: String,
        val sizeA: Long,
        val sizeB: Long,
        val sha256A: String?,
        val sha256B: String?,
        val certificateChanged: Boolean,
        val permissionsAdded: List<String>,
        val permissionsRemoved: List<String>,
        val componentsAdded: List<String>,
        val componentsRemoved: List<String>,
        val classesAdded: List<String>,
        val classesRemoved: List<String>,
        val changedEntries: List<String>,
        val addedEntries: List<String>,
        val removedEntries: List<String>
    )

    data class Snapshot(
        val version: String,
        val size: Long,
        val sha256: String?,
        val permissions: Set<String>,
        val components: Set<String>,
        val classes: Set<String>,
        val entries: Map<String, Long>
    )

    fun copyToCache(context: Context, uri: Uri, prefix: String): File {
        val dir = File(context.cacheDir, "diff").apply { mkdirs() }
        val name = uri.lastPathSegment?.substringAfterLast('/')?.ifBlank { "$prefix.apk" } ?: "$prefix.apk"
        val target = File(dir, "${prefix}_$name")
        context.contentResolver.openInputStream(uri)?.use { input ->
            target.outputStream().use { input.copyTo(it) }
        }
        return target
    }

    suspend fun compare(a: File, b: File): Result = withContext(Dispatchers.IO) {
        val sa = snapshot(a)
        val sb = snapshot(b)

        val entriesA = sa.entries.keys
        val entriesB = sb.entries.keys
        val added = (entriesB - entriesA).sorted()
        val removed = (entriesA - entriesB).sorted()
        val changed = entriesA.intersect(entriesB)
            .filter { sa.entries[it] != sb.entries[it] }
            .sorted()

        Result(
            versionA = sa.version,
            versionB = sb.version,
            sizeA = sa.size,
            sizeB = sb.size,
            sha256A = sa.sha256,
            sha256B = sb.sha256,
            certificateChanged = sa.sha256 != null && sb.sha256 != null && sa.sha256 != sb.sha256,
            permissionsAdded = (sb.permissions - sa.permissions).sorted(),
            permissionsRemoved = (sa.permissions - sb.permissions).sorted(),
            componentsAdded = (sb.components - sa.components).sorted(),
            componentsRemoved = (sa.components - sb.components).sorted(),
            classesAdded = (sb.classes - sa.classes).sorted(),
            classesRemoved = (sa.classes - sb.classes).sorted(),
            changedEntries = changed,
            addedEntries = added,
            removedEntries = removed
        )
    }

    private fun snapshot(file: File): Snapshot {
        var version = "?"
        var permissions = emptySet<String>()
        var components = emptySet<String>()

        runCatching {
            val module = ApkModule.loadApkFile(file)
            val manifest = module.androidManifest
            val root = manifest?.documentElement
            if (root != null) {
                version = listOfNotNull(
                    root.attr("versionName"),
                    root.attr("versionCode")?.let { "($it)" }
                ).joinToString(" ")
                permissions = manifest.usesPermissions?.toSet() ?: emptySet()
                components = buildSet {
                    root.listElements("activity").forEach { it.attr("name")?.let { n -> add("activity $n") } }
                    root.listElements("service").forEach { it.attr("name")?.let { n -> add("service $n") } }
                    root.listElements("receiver").forEach { it.attr("name")?.let { n -> add("receiver $n") } }
                    root.listElements("provider").forEach { it.attr("name")?.let { n -> add("provider $n") } }
                }
            }
            runCatching { module.close() }
        }

        val entries = LinkedHashMap<String, Long>()
        val classes = LinkedHashSet<String>()
        ZipFile(file).use { zip ->
            // Class-level diff is what actually tells you code was injected.
            zip.entries().asSequence()
                .filter { !it.isDirectory && it.name.matches(Regex("""classes\d*\.dex""")) }
                .forEach { entry ->
                    runCatching {
                        io.glasshouse.re.engines.SmaliEngine
                            .openDex(file).classes.forEach {
                                classes.add(it.type.removePrefix("L").removeSuffix(";").replace('/', '.'))
                            }
                    }
                }
            val e = zip.entries()
            while (e.hasMoreElements()) {
                val entry = e.nextElement()
                if (entry.isDirectory) continue
                entries[entry.name] = entry.crc
            }
        }

        return Snapshot(
            version = version,
            size = file.length(),
            sha256 = signingCertSha256(file),
            permissions = permissions,
            components = components,
            classes = classes,
            entries = entries
        )
    }

    /** SHA-256 of the signing certificate — stable identity of the publisher. */
    private fun signingCertSha256(file: File): String? =
        runCatching { io.glasshouse.re.intel.ApkSignatureReader.read(file).sha256 }.getOrNull()

    private fun com.reandroid.arsc.chunk.xml.ResXmlElement.attr(name: String): String? {
        val attrs = runCatching { getAttributes() }.getOrNull() ?: return null
        while (attrs.hasNext()) {
            val a = attrs.next()
            val attrName = runCatching { a.name }.getOrNull() ?: continue
            if (attrName.equals(name, ignoreCase = true) || attrName.equals("android:$name", ignoreCase = true)) {
                return runCatching { a.valueString }.getOrNull()?.takeIf { it.isNotBlank() }
                    ?: runCatching { a.valueAsString }.getOrNull()
            }
        }
        return null
    }
}
