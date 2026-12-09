/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.engines

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import org.jf.dexlib2.DexFileFactory
import org.jf.dexlib2.Opcodes
import org.jf.dexlib2.iface.ClassDef
import org.jf.dexlib2.iface.Method
import org.jf.dexlib2.iface.instruction.ReferenceInstruction
import org.jf.dexlib2.iface.reference.MethodReference
import org.jf.dexlib2.iface.reference.StringReference
import org.jf.dexlib2.iface.reference.TypeReference
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import kotlin.coroutines.coroutineContext

/**
 * GLASSHOUSE bytecode layer.
 *
 * dexlib2 is already used by the base project for dex→jar conversion, so it is already on the
 * classpath. This engine gives us what a pure decompiler cannot:
 *   • per-class smali-like listing generated in-memory (no baksmali jar needed)
 *   • full-text search over classes/methods/fields/strings across every dex
 *   • xrefs (who calls this method / who reads this field)
 *   • call graph traversal with depth limit
 *   • string-intel (activity names, URLs, reflection targets)
 */
object SmaliEngine {

    // Держим кэш под контролем по суммарному размеру dex, а не по числу файлов:
    // три раздутых dex переполняют память быстрее, чем десять маленьких.
    private const val MAX_CACHE_BYTES = 192L * 1024 * 1024
    private const val MAX_CACHED_DEX = 12

    private data class IndexedDex(
        val file: File,
        val classes: List<ClassDef>
    )

    // Открытые dex: доступ строго под lock (поиск, граф и xrefs идут из разных потоков).
    private val cache = LinkedHashMap<String, IndexedDex>(16, 0.75f, true)
    private val cacheLock = Any()

    /* ------------------------------------------------------------------ */
    /* Loading                                                             */
    /* ------------------------------------------------------------------ */

    /**
     * Opens either a raw .dex or a container (apk/apks/xapk/jar) by sniffing the magic bytes.
     * dexlib2 requires the right entry point: loadDexFile for raw dex, loadDexEntry for archives.
     */
    fun openDex(file: File): org.jf.dexlib2.iface.DexFile {
        val isRawDex = runCatching {
            file.inputStream().use { input ->
                val head = ByteArray(4)
                input.read(head) == 4 &&
                    head[0] == 'd'.code.toByte() && head[1] == 'e'.code.toByte() &&
                    head[2] == 'x'.code.toByte() && head[3] == 0x0A.toByte()
            }
        }.getOrDefault(false)

        return if (isRawDex) {
            DexFileFactory.loadDexFile(file, Opcodes.getDefault())
        } else {
            DexFileFactory.loadDexEntry(file, "classes.dex", false, Opcodes.getDefault()).dexFile
        }
    }

    private fun cachedBytesLocked(): Long = cache.values.sumOf { it.file.length() }

    private fun loadDex(dexFile: File): IndexedDex {
        val key = "${dexFile.absolutePath}:${dexFile.lastModified()}"
        synchronized(cacheLock) {
            cache[key]?.let { return it }
        }
        // Открытие и разбор — вне lock: иначе один большой dex блокирует поиск в остальных.
        val dex = openDex(dexFile)
        val indexed = IndexedDex(dexFile, dex.classes.toList())
        synchronized(cacheLock) {
            cache[key] = indexed
            while (cache.size > 1 && (cache.size > MAX_CACHED_DEX || cachedBytesLocked() > MAX_CACHE_BYTES)) {
                val eldest = cache.entries.first().key
                cache.remove(eldest)
            }
            cache[key] = indexed
        }
        return indexed
    }

    /** Сбрасывает кэш dex — при закрытии пакета, иначе память живёт до убийства процесса. */
    fun clearCache() {
        synchronized(cacheLock) { cache.clear() }
    }

    fun loadClasses(dexFiles: List<File>): List<Pair<File, ClassDef>> {
        val out = ArrayList<Pair<File, ClassDef>>()
        dexFiles.filter { it.isFile && it.name.endsWith(".dex") }.forEach { file ->
            runCatching { loadDex(file).classes.forEach { out.add(file to it) } }
        }
        return out
    }

    /* ------------------------------------------------------------------ */
    /* Search                                                              */
    /* ------------------------------------------------------------------ */

    data class SearchHit(
        val dexFile: String,
        val className: String,
        val member: String,
        val kind: String, // class | method | field | string
        val snippet: String,
        val line: Int = 0
    )

    suspend fun search(
        dexFiles: List<File>,
        query: String,
        regex: Boolean = false,
        caseSensitive: Boolean = false,
        inStrings: Boolean = true,
        inMethods: Boolean = true,
        inFields: Boolean = true,
        inClasses: Boolean = true,
        limit: Int = 500
    ): List<SearchHit> = withContext(Dispatchers.Default) {
        if (query.isBlank()) return@withContext emptyList()
        val regexCompiled = if (regex) {
            runCatching {
                if (caseSensitive) Regex(query) else Regex(query, RegexOption.IGNORE_CASE)
            }.getOrNull() ?: return@withContext emptyList()
        } else null

        val matcher: (String) -> Boolean = { s: String ->
            if (regexCompiled != null) regexCompiled.containsMatchIn(s)
            else s.contains(query, ignoreCase = !caseSensitive)
        }

        val hits = ArrayList<SearchHit>(minOf(limit, 200))
        for ((file, cls) in loadClasses(dexFiles)) {
            coroutineContext.ensureActive()
            if (hits.size >= limit) break
            val className = cls.type.replace('/', '.').removePrefix("L").removeSuffix(";")

            if (inClasses && matcher(className)) {
                hits += SearchHit(file.name, className, className, "class", "объявление класса")
            }
            if (inMethods) {
                for (m in cls.methods) {
                    if (hits.size >= limit) break
                    val sig = "${m.name}${m.parameterTypes.joinToString(",", "(", ")") { it.toString().replace('/', '.') }}"
                    if (matcher(sig) || matcher("$className#$sig")) {
                        hits += SearchHit(file.name, className, sig, "method", "объявление метода")
                    }
                }
            }
            if (inFields) {
                for (f in cls.fields) {
                    if (hits.size >= limit) break
                    if (matcher(f.name)) {
                        hits += SearchHit(file.name, className, f.name, "field", "поле ${f.type.replace('/', '.')}")
                    }
                }
            }
            if (inStrings) {
                for (m in cls.methods) {
                    if (hits.size >= limit) break
                    val code = m.implementation ?: continue
                    for (ins in code.instructions) {
                        if (ins is ReferenceInstruction && ins.reference is StringReference) {
                            val value = ins.reference.toString()
                            if (matcher(value)) {
                                hits += SearchHit(
                                    dexFile = file.name,
                                    className = className,
                                    member = "${m.name}",
                                    kind = "string",
                                    snippet = value.take(200)
                                )
                                if (hits.size >= limit) break
                            }
                        }
                    }
                }
            }
        }
        hits
    }

    /* ------------------------------------------------------------------ */
    /* Smali listing (in-memory, no external tool)                         */
    /* ------------------------------------------------------------------ */

    suspend fun smaliFor(dexFiles: List<File>, className: String): String? =
        withContext(Dispatchers.Default) {
            val wanted = normalizeType(className)
            for ((_, cls) in loadClasses(dexFiles)) {
                coroutineContext.ensureActive()
                if (cls.type == wanted) return@withContext renderSmali(cls)
            }
            null
        }

    fun renderSmali(cls: ClassDef): String {
        val sb = StringBuilder(4096)
        sb.append(".class ").append(accessFlags(cls.accessFlags)).append(' ').append(cls.type).append('\n')
        cls.superclass?.let { sb.append(".super ").append(it).append('\n') }
        cls.interfaces.forEach { sb.append(".implements ").append(it).append('\n') }
        cls.sourceFile?.let { sb.append(".source \"").append(it).append("\"\n") }
        sb.append('\n')

        cls.fields.forEach { f ->
            sb.append(".field ").append(accessFlags(f.accessFlags)).append(' ').append(f.name)
                .append(':').append(f.type)
            val iv = f.initialValue
            if (iv != null) sb.append(" = ").append(iv.toString())
            sb.append('\n')
        }
        if (cls.fields.any()) sb.append('\n')

        cls.methods.forEach { m ->
            sb.append(".method ").append(accessFlags(m.accessFlags)).append(' ').append(m.name)
                .append('(').append(m.parameterTypes.joinToString("")).append(')')
                .append(m.returnType).append('\n')
            val impl = m.implementation
            if (impl == null) {
                sb.append("    # abstract / native\n")
            } else {
                val regs = impl.registerCount
                sb.append("    .registers ").append(regs).append('\n')
                impl.instructions.forEach { ins ->
                    sb.append("    ").append(ins.opcode.name.lowercase().replace('_', '-'))
                    when (ins) {
                        is ReferenceInstruction -> sb.append(' ').append(ins.reference.toString())
                        else -> {
                            val out = ins.toString()
                            if (out.isNotBlank()) sb.append(' ').append(out)
                        }
                    }
                    sb.append('\n')
                }
                if (impl.tryBlocks.isNotEmpty()) {
                    sb.append("    # try/catch blocks: ").append(impl.tryBlocks.size).append('\n')
                }
            }
            sb.append(".end method\n\n")
        }
        return sb.toString()
    }

    private fun normalizeType(name: String): String = when {
        name.startsWith("L") && name.endsWith(";") -> name
        else -> "L" + name.replace('.', '/') + ";"
    }

    private fun accessFlags(flags: Int): String {
        val parts = ArrayList<String>()
        val map = linkedMapOf(
            0x1 to "public", 0x2 to "private", 0x4 to "protected", 0x8 to "static",
            0x10 to "final", 0x20 to "synchronized", 0x40 to "volatile", 0x80 to "transient",
            0x100 to "native", 0x200 to "interface", 0x400 to "abstract", 0x800 to "strictfp",
            0x1000 to "synthetic", 0x2000 to "annotation", 0x4000 to "enum", 0x10000 to "constructor"
        )
        map.forEach { (bit, label) -> if (flags and bit != 0) parts.add(label) }
        return parts.joinToString(" ")
    }

    /* ------------------------------------------------------------------ */
    /* Call graph                                                          */
    /* ------------------------------------------------------------------ */

    data class GraphNode(
        val id: String,
        val label: String,
        val depth: Int,
        val external: Boolean,
        val dex: String
    )

    data class GraphEdge(val from: String, val to: String)

    data class CallGraph(
        val root: String,
        val nodes: List<GraphNode>,
        val edges: List<GraphEdge>
    )

    suspend fun callGraph(
        dexFiles: List<File>,
        rootClass: String,
        rootMethod: String? = null,
        direction: Direction = Direction.OUTGOING,
        depthLimit: Int = 3,
        nodeLimit: Int = 220
    ): CallGraph = withContext(Dispatchers.Default) {
        val all = loadClasses(dexFiles)
        val byClass = HashMap<String, ClassDef>(all.size)
        all.forEach { (_, cls) -> byClass[cls.type] = cls }

        val nodes = LinkedHashMap<String, GraphNode>()
        val edges = LinkedHashSet<GraphEdge>()

        fun methodKey(cls: String, m: Method): String =
            "$cls->${m.name}(${m.parameterTypes.joinToString("")})${m.returnType}"

        val rootType = normalizeType(rootClass)
        val rootCls = byClass[rootType] ?: return@withContext CallGraph(rootClass, emptyList(), emptyList())

        val startMethods = rootCls.methods.filter { rootMethod == null || it.name == rootMethod }
            .ifEmpty { rootCls.methods.take(1) }
        startMethods.forEach { m ->
            val id = methodKey(rootType, m)
            nodes[id] = GraphNode(id, human(m, rootType), 0, false, "")
        }

        var frontier = nodes.keys.toList()
        var depth = 0
        while (frontier.isNotEmpty() && depth < depthLimit && nodes.size < nodeLimit) {
            val next = ArrayList<String>()
            coroutineContext.ensureActive()
            when (direction) {
                Direction.OUTGOING -> {
                    frontier.forEach { key ->
                        val (clsType, name) = parseKey(key)
                        val cls = byClass[clsType] ?: return@forEach
                        cls.methods.filter { it.name == name }.forEach { m ->
                            callees(m).forEach { ref ->
                                val targetCls = ref.definingClass
                                val targetId = "$targetCls->${ref.name}(${ref.parameterTypes.joinToString("")})${ref.returnType}"
                                val external = !byClass.containsKey(targetCls)
                                if (!nodes.containsKey(targetId) && nodes.size < nodeLimit) {
                                    nodes[targetId] = GraphNode(
                                        targetId,
                                        humanRef(ref, targetCls),
                                        depth + 1,
                                        external,
                                        byClass[targetCls]?.let { "" } ?: ""
                                    )
                                    next.add(targetId)
                                }
                                edges.add(GraphEdge(key, targetId))
                            }
                        }
                    }
                }
                Direction.INCOMING -> {
                    frontier.forEach { key ->
                        val (clsType, name) = parseKey(key)
                        all.forEach { (_, cls) ->
                            cls.methods.forEach { m ->
                                if (callees(m).any { it.definingClass == clsType && it.name == name }) {
                                    val callerId = methodKey(cls.type, m)
                                    if (!nodes.containsKey(callerId) && nodes.size < nodeLimit) {
                                        nodes[callerId] = GraphNode(callerId, human(m, cls.type), depth + 1, false, "")
                                        next.add(callerId)
                                    }
                                    edges.add(GraphEdge(callerId, key))
                                }
                            }
                        }
                    }
                }
            }
            frontier = next
            depth++
        }
        CallGraph(rootClass, nodes.values.toList(), edges.toList())
    }

    enum class Direction { OUTGOING, INCOMING }

    private fun callees(m: Method): List<MethodReference> {
        val impl = m.implementation ?: return emptyList()
        val out = ArrayList<MethodReference>()
        impl.instructions.forEach { ins ->
            if (ins is ReferenceInstruction) {
                val ref = ins.reference
                if (ref is MethodReference) out.add(ref)
            }
        }
        return out
    }

    private fun parseKey(key: String): Pair<String, String> {
        val cls = key.substringBefore("->")
        val name = key.substringAfter("->").substringBefore('(')
        return cls to name
    }

    private fun human(m: Method, cls: String): String =
        "${simple(cls)}.${m.name}(${m.parameterTypes.size})"

    private fun humanRef(ref: MethodReference, cls: String): String =
        "${simple(cls)}.${ref.name}(${ref.parameterTypes.size})"

    private fun simple(type: String): String =
        type.removePrefix("L").removeSuffix(";").replace('/', '.').substringAfterLast('.')

    /* ------------------------------------------------------------------ */
    /* Xrefs                                                               */
    /* ------------------------------------------------------------------ */

    data class Xref(
        val className: String,
        val method: String,
        val kind: String,
        val detail: String
    )

    suspend fun xrefs(
        dexFiles: List<File>,
        targetClass: String,
        targetMember: String? = null
    ): List<Xref> = withContext(Dispatchers.Default) {
        val wanted = normalizeType(targetClass)
        val out = ArrayList<Xref>()
        for ((_, cls) in loadClasses(dexFiles)) {
            coroutineContext.ensureActive()
            cls.methods.forEach { m ->
                val impl = m.implementation ?: return@forEach
                for (ins in impl.instructions) {
                    if (ins !is ReferenceInstruction) continue
                    when (val ref = ins.reference) {
                        is MethodReference -> {
                            if (ref.definingClass == wanted && (targetMember == null || ref.name == targetMember)) {
                                out += Xref(
                                    className = cls.type.readable(),
                                    method = m.name,
                                    kind = "call",
                                    detail = "вызывает ${ref.name}(${ref.parameterTypes.joinToString(",") { it.toString().readable() }})"
                                )
                            }
                        }
                        is TypeReference -> {
                            if (ref.type == wanted) {
                                out += Xref(cls.type.readable(), m.name, "type", "использует тип")
                            }
                        }
                        is org.jf.dexlib2.iface.reference.FieldReference -> {
                            if (ref.definingClass == wanted && (targetMember == null || ref.name == targetMember)) {
                                out += Xref(cls.type.readable(), m.name, "field", "обращается к полю ${ref.name}")
                            }
                        }
                        else -> {}
                    }
                }
            }
            if (out.size > 1000) break
        }
        out
    }

    fun String.readable(): String = removePrefix("L").removeSuffix(";").replace('/', '.')
}
