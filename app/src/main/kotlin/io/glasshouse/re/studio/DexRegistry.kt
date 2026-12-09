/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.studio

import io.glasshouse.re.workspace.Workspace
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Кэш разобранных dex для дизассемблера.
 *
 * Зачем отдельно от SmaliEngine: там кэш держит готовые листинги классов под лимит памяти,
 * а Studio нужен быстрый произвольный доступ «класс → ClassDef» и «класс+сигнатура → Method»
 * на каждый тап. Разбор одного dex стоит миллисекунды, но делать его на каждый клик нельзя,
 * поэтому ClassDef-ы индексируются один раз на пакет.
 */
object DexRegistry {

    private val byApk = ConcurrentHashMap<String, Index>()

    private class Index(
        val classes: Map<String, ClassDef>,
        val order: List<String>
    )

    private fun indexFor(pkg: Workspace.Loaded): Index {
        val key = "${pkg.apkFile.absolutePath}:${pkg.apkFile.lastModified()}"
        byApk[key]?.let { return it }

        val map = LinkedHashMap<String, ClassDef>()
        val order = ArrayList<String>()
        for (dexFile in pkg.dexFiles.filter { it.isFile && it.name.endsWith(".dex") }) {
            runCatching {
                val dex = io.glasshouse.re.engines.SmaliEngine.openDex(dexFile)
                for (cls in dex.classes) {
                    val name = cls.type.readableType()
                    if (!map.containsKey(name)) {
                        map[name] = cls
                        order += name
                    }
                }
            }
        }
        val index = Index(map, order)
        // держим только текущий пакет, иначе старые dex-ы висят в памяти после смены файла
        if (byApk.size > 1) byApk.clear()
        byApk[key] = index
        return index
    }

    fun findClass(pkg: Workspace.Loaded, className: String): ClassDef? {
        val index = indexFor(pkg)
        index.classes[className]?.let { return it }
        // допускаем ввод в дескрипторной форме Lpkg/Name;
        val normalized = className.normalizeType().readableType()
        return index.classes[normalized]
    }

    fun findMethod(pkg: Workspace.Loaded, className: String, sig: MethodSig): Method? {
        val cls = findClass(pkg, className) ?: return null
        return cls.methods.firstOrNull { m ->
            m.name == sig.name &&
                m.parameterTypes.map { it.readableType() } == sig.parameterTypes &&
                m.returnType.readableType() == sig.returnType
        }
    }

    fun methodSignatures(pkg: Workspace.Loaded, className: String): List<MethodSig> {
        val cls = findClass(pkg, className) ?: return emptyList()
        return DisasmEngine.classListing(cls).methods
    }

    /** Все ClassDef пакета — для проходов «кто ссылается на кого» по всему dex. */
    fun allClasses(pkg: Workspace.Loaded): List<ClassDef> {
        val index = indexFor(pkg)
        return index.order.mapNotNull { index.classes[it] }
    }

    fun hasCode(method: Method?): Boolean = method?.implementation != null

    fun clear() = byApk.clear()

    /** Все dex-файлы, которые сейчас в индексе — для «поиска по всем методам». */
    fun dexFiles(pkg: Workspace.Loaded): List<File> = pkg.dexFiles.filter { it.isFile && it.name.endsWith(".dex") }
}
