/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.engines

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.writer.pool.DexPool
import java.io.File
import java.util.zip.ZipFile

/**
 * GLASSHOUSE killer feature: decompile ONE class on demand.
 *
 * The base app can only decompile the whole package (minutes, gigabytes of output). Here we
 * carve the requested class out of the dex, hand that single-class dex to the chosen engine and
 * return the Java source in under a second — the "IDE feel" the original tool never had.
 */
object OnDemandDecompiler {

    private val cache = object : LinkedHashMap<String, String>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, String>?): Boolean = size > 40
    }

    data class Result(
        val className: String,
        val javaSource: String?,
        val smaliSource: String,
        val engine: String,
        val elapsedMs: Long,
        val error: String? = null
    )

    /**
     * @param apkFile package to read (apk/apks/xapk all work — we just scan entries for classes*.dex)
     * @param className dotted or descriptor class name
     * @param engineId one of DecompilerRegistry ids; "smali" skips Java decompilation
     */
    suspend fun decompile(
        apkFile: File,
        className: String,
        engineId: String = "jadx",
        cacheDir: File
    ): Result = withContext(Dispatchers.IO) {
        val started = System.currentTimeMillis()
        val wantedType = normalize(className)
        val key = "${apkFile.absolutePath}:${apkFile.lastModified()}:$wantedType:$engineId"
        cache[key]?.let {
            return@withContext Result(className, it, "", engineId, 0)
        }

        val work = File(cacheDir, "jit").apply { mkdirs() }
        val dexFiles = extractDexes(apkFile, work)
        val cls = findClass(dexFiles, wantedType)
            ?: return@withContext Result(
                className, null, "", engineId,
                System.currentTimeMillis() - started,
                "Класс $className не найден в dex"
            )

        val smali = SmaliEngine.renderSmali(cls)
        if (engineId == "smali") {
            return@withContext Result(className, null, smali, "smali", System.currentTimeMillis() - started)
        }

        val singleDexDir = File(work, "single").apply { deleteRecursively(); mkdirs() }
        val singleDex = File(singleDexDir, "classes.dex")
        runCatching {
            // Carve a one-class dex out of the package so the engine only touches what we asked for.
            val single = object : org.jf.dexlib2.iface.DexFile {
                override fun getOpcodes() = Opcodes.getDefault()
                override fun getClasses(): Set<ClassDef> = setOf(cls)
            }
            DexPool.writeTo(singleDex.absolutePath, single)
        }

        val outDir = File(work, "out").apply { deleteRecursively(); mkdirs() }
        val engine = DecompilerRegistry.getEngine(engineId)
            ?: DecompilerRegistry.getAllEngines().firstOrNull()
        val ok = runCatching {
            engine?.decompile(
                inputDirectory = if (engine.requiresJarInput) buildJar(singleDex, work) else singleDexDir,
                outputDirectory = outDir,
                keepIntermediateFiles = false,
                printStream = null
            ) ?: false
        }.getOrDefault(false)

        val java = if (ok) findJavaSource(outDir, className) else null
        if (java != null) cache[key] = java

        Result(
            className = className,
            javaSource = java,
            smaliSource = smali,
            engine = engine?.name ?: engineId,
            elapsedMs = System.currentTimeMillis() - started,
            error = if (java == null) "Движок ${engine?.name ?: engineId} не вернул исходник (попробуйте CFR/Procyon)" else null
        )
    }

    /** Wraps a dex into a jar for engines that want jar input (CFR, Procyon, FernFlower). */
    private fun buildJar(dex: File, work: File): File {
        val jar = File(work, "single-${dex.parentFile.name}.jar")
        java.util.zip.ZipOutputStream(jar.outputStream()).use { zos ->
            zos.putNextEntry(java.util.zip.ZipEntry("classes.dex"))
            dex.inputStream().use { it.copyTo(zos) }
            zos.closeEntry()
        }
        return jar
    }

    private fun extractDexes(apkFile: File, work: File): List<File> {
        if (apkFile.extension.equals("dex", true)) return listOf(apkFile)
        val out = ArrayList<File>()
        ZipFile(apkFile).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                if (e.isDirectory) continue
                if (!e.name.matches(Regex("""classes\d*\.dex"""))) continue
                val target = File(work, e.name)
                if (!target.exists() || target.length() != e.size) {
                    zip.getInputStream(e).use { input -> target.outputStream().use { input.copyTo(it) } }
                }
                out.add(target)
            }
        }
        return out
    }

    private fun findClass(dexFiles: List<File>, wantedType: String): ClassDef? {
        dexFiles.forEach { file ->
            runCatching {
                SmaliEngine.openDex(file).classes.firstOrNull { it.type == wantedType }?.let { return it }
            }
        }
        return null
    }

    private fun findJavaSource(outDir: File, className: String): String? {
        val simple = className.substringAfterLast('.')
        val candidates = outDir.walkTopDown().filter { it.isFile && it.name == "$simple.java" }.toList()
        val preferred = candidates.firstOrNull { it.path.replace('/', '.').contains(className.replace('.', '/')) }
            ?: candidates.firstOrNull()
        return preferred?.readText()
    }

    private fun normalize(name: String): String =
        if (name.startsWith("L") && name.endsWith(";")) name else "L" + name.replace('.', '/') + ";"

    /** All class names in the package — used by the built-in class browser. */
    suspend fun listClasses(apkFile: File, cacheDir: File): List<String> = withContext(Dispatchers.IO) {
        val work = File(cacheDir, "jit").apply { mkdirs() }
        val out = LinkedHashSet<String>()
        extractDexes(apkFile, work).forEach { file ->
            runCatching {
                SmaliEngine.openDex(file).classes
                    .mapTo(out) { it.type.removePrefix("L").removeSuffix(";").replace('/', '.') }
            }
        }
        out.sorted()
    }
}
