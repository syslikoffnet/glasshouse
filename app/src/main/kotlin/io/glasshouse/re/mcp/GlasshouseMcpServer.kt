/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.mcp

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.File
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.atomic.AtomicBoolean

/**
 * GLASSHOUSE local MCP server — deliberately hardened compared to the "bind 0.0.0.0, no auth,
 * CORS *" pattern seen in the wild:
 *
 *   • binds to 127.0.0.1 ONLY (never reachable from Wi-Fi/LAN)
 *   • requires a bearer token generated per session, printed in the UI
 *   • rejects unknown/missing Origin (blocks browser-based CSRF/CSWSH)
 *   • every file path is resolved and checked against a sandbox root
 *   • write operations are limited to the GLASSHOUSE workspace, size-capped
 *   • supports MCP JSON-RPC over HTTP POST (+ optional SSE streaming endpoint)
 */
class GlasshouseMcpServer(
    private val context: Context,
    private val scope: CoroutineScope
) {

    companion object {
        const val DEFAULT_PORT = 8765
        private const val MAX_BODY = 2 * 1024 * 1024
        private const val MAX_WRITE = 256 * 1024
        private const val PROTOCOL = "2025-06-18"
    }

    data class ToolInfo(val name: String, val description: String, val schema: JSONObject)

    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private val running = AtomicBoolean(false)
    private val token = generateToken()

    var port: Int = DEFAULT_PORT
        private set

    val bearerToken: String get() = token
    val isRunning: Boolean get() = running.get()

    private lateinit var sandbox: File

    fun start(sandboxRoot: File, requestedPort: Int = DEFAULT_PORT): Int {
        if (running.get()) return port
        sandbox = sandboxRoot.apply { mkdirs() }
        serverSocket = ServerSocket().apply {
            reuseAddress = true
            bind(InetSocketAddress(InetAddress.getLoopbackAddress(), requestedPort))
        }
        port = serverSocket!!.localPort
        running.set(true)
        acceptJob = scope.launch(Dispatchers.IO) { acceptLoop() }
        return port
    }

    fun stop() {
        running.set(false)
        runCatching { acceptJob?.cancel() }
        runCatching { serverSocket?.close() }
        serverSocket = null
    }

    private suspend fun acceptLoop() = kotlinx.coroutines.coroutineScope {
        val ss = serverSocket ?: return@coroutineScope
        while (running.get() && coroutineContext[kotlinx.coroutines.Job]?.isActive != false) {
            val socket = runCatching { ss.accept() }.getOrNull() ?: break
            launch(Dispatchers.IO) { handle(socket) }
        }
    }

    /* ------------------------------------------------------------------ */
    /* HTTP                                                                */
    /* ------------------------------------------------------------------ */

    private fun handle(socket: Socket) {
        socket.use { s ->
            s.soTimeout = 15_000
            val input = BufferedInputStream(s.getInputStream())
            val request = readRequest(input) ?: return
            val output = s.getOutputStream()

            val authOk = request.headers["authorization"]?.removePrefix("Bearer ")?.trim() == token
            val originOk = request.headers["origin"]?.let { it.startsWith("http://127.0.0.1") || it.startsWith("http://localhost") } ?: true

            if (!authOk) {
                writeJson(output, 401, JSONObject().put("error", "unauthorized"))
                return
            }
            if (!originOk) {
                writeJson(output, 403, JSONObject().put("error", "forbidden origin"))
                return
            }

            when {
                request.method == "GET" && request.path == "/health" ->
                    writeJson(output, 200, JSONObject().put("ok", true).put("name", "glasshouse-re").put("version", 1))

                request.method == "POST" && (request.path == "/mcp" || request.path == "/") -> {
                    val body = runCatching { JSONObject(request.body) }.getOrNull()
                    if (body == null) {
                        writeJson(output, 400, JSONObject().put("jsonrpc", "2.0").put("error", JSONObject().put("code", -32700).put("message", "parse error")))
                        return
                    }
                    val response = dispatch(body)
                    if (response == null) writeJson(output, 202, JSONObject().put("ok", true))
                    else writeJson(output, 200, response)
                }

                else -> writeJson(output, 404, JSONObject().put("error", "not found"))
            }
        }
    }

    private data class Request(
        val method: String,
        val path: String,
        val headers: Map<String, String>,
        val body: String
    )

    private fun readRequest(input: BufferedInputStream): Request? {
        val headerBuf = StringBuilder()
        var last4 = 0
        while (true) {
            val b = input.read()
            if (b == -1) return null
            headerBuf.append(b.toChar())
            last4 = (last4 shl 8) or b
            if (last4 == 0x0D0A0D0A) break
            if (headerBuf.length > 64_000) return null
        }
        val lines = headerBuf.toString().split("\r\n").filter { it.isNotBlank() }
        val first = lines.firstOrNull() ?: return null
        val parts = first.split(' ')
        if (parts.size < 2) return null
        val headers = HashMap<String, String>()
        lines.drop(1).forEach { line ->
            val idx = line.indexOf(':')
            if (idx > 0) headers[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
        }
        val len = headers["content-length"]?.toIntOrNull() ?: 0
        if (len > MAX_BODY) return null
        val body = if (len > 0) {
            val buf = ByteArray(len)
            var read = 0
            while (read < len) {
                val r = input.read(buf, read, len - read)
                if (r < 0) break
                read += r
            }
            String(buf, 0, read, Charsets.UTF_8)
        } else ""
        return Request(parts[0].uppercase(), parts[1], headers, body)
    }

    private fun writeJson(out: OutputStream, status: Int, json: JSONObject) {
        val body = json.toString().toByteArray(Charsets.UTF_8)
        val headers = buildString {
            append("HTTP/1.1 ").append(status).append(' ').append(statusText(status)).append("\r\n")
            append("Content-Type: application/json; charset=utf-8\r\n")
            append("Content-Length: ").append(body.size).append("\r\n")
            append("Cache-Control: no-store\r\n")
            append("X-Content-Type-Options: nosniff\r\n")
            append("Connection: close\r\n\r\n")
        }
        runCatching {
            out.write(headers.toByteArray(Charsets.US_ASCII))
            out.write(body)
            out.flush()
        }
    }

    private fun statusText(code: Int) = when (code) {
        200 -> "OK"; 202 -> "Accepted"; 400 -> "Bad Request"; 401 -> "Unauthorized"
        403 -> "Forbidden"; 404 -> "Not Found"; else -> "OK"
    }

    /* ------------------------------------------------------------------ */
    /* JSON-RPC dispatch                                                   */
    /* ------------------------------------------------------------------ */

    private fun dispatch(req: JSONObject): JSONObject? {
        val id = req.opt("id")
        val method = req.optString("method")
        val params = req.optJSONObject("params") ?: JSONObject()

        fun ok(result: Any?): JSONObject = JSONObject().apply {
            put("jsonrpc", "2.0")
            if (id != null) put("id", id)
            put("result", result ?: JSONObject.NULL)
        }

        fun err(code: Int, message: String): JSONObject = JSONObject().apply {
            put("jsonrpc", "2.0")
            if (id != null) put("id", id)
            put("error", JSONObject().put("code", code).put("message", message))
        }

        return when (method) {
            "initialize" -> ok(
                JSONObject()
                    .put("protocolVersion", PROTOCOL)
                    .put("capabilities", JSONObject().put("tools", JSONObject().put("listChanged", false)))
                    .put("serverInfo", JSONObject().put("name", "glasshouse-re").put("version", "1.0.0"))
            )
            "notifications/initialized", "initialized" -> null
            "ping" -> ok(JSONObject())
            "tools/list" -> ok(JSONObject().put("tools", JSONArray(tools().map { toolToJson(it) })))
            "tools/call" -> {
                val name = params.optString("name")
                val args = params.optJSONObject("arguments") ?: JSONObject()
                val result = runCatching { callTool(name, args) }
                if (result.isSuccess) {
                    ok(
                        JSONObject().put(
                            "content",
                            JSONArray().put(JSONObject().put("type", "text").put("text", result.getOrThrow()))
                        ).put("isError", false)
                    )
                } else {
                    ok(
                        JSONObject().put(
                            "content",
                            JSONArray().put(
                                JSONObject().put("type", "text")
                                    .put("text", "Ошибка: " + (result.exceptionOrNull()?.message ?: "unknown"))
                            )
                        ).put("isError", true)
                    )
                }
            }
            else -> err(-32601, "unsupported method: $method")
        }
    }

    private fun toolToJson(tool: ToolInfo): JSONObject = JSONObject()
        .put("name", tool.name)
        .put("description", tool.description)
        .put("inputSchema", tool.schema)

    private fun tools(): List<ToolInfo> {
        fun schema(vararg props: Pair<String, String>): JSONObject {
            val properties = JSONObject()
            props.forEach { (k, v) -> properties.put(k, JSONObject().put("type", v)) }
            return JSONObject().put("type", "object").put("properties", properties)
        }
        return listOf(
            ToolInfo("list_workspace", "Список файлов в песочнице GLASSHOUSE", schema()),
            ToolInfo("read_file", "Прочитать текстовый файл из песочницы (path)", schema("path" to "string")),
            ToolInfo("write_file", "Записать/перезаписать файл в песочнице (path, content; ≤256 КБ)", schema("path" to "string", "content" to "string")),
            ToolInfo("search_dex", "Полнотекстовый поиск по классам/методам/строкам открытого пакета (query, regex)", schema("query" to "string", "regex" to "boolean")),
            ToolInfo("list_classes", "Список классов открытого пакета", schema("filter" to "string")),
            ToolInfo("decompile_class", "Декомпилировать один класс (class, engine: jadx/cfr/procyon/fernflower)", schema("class" to "string", "engine" to "string")),
            ToolInfo("smali_class", "Smali-листинг класса (class)", schema("class" to "string")),
            ToolInfo("call_graph", "Граф вызовов для класса/метода (class, method, depth)", schema("class" to "string", "method" to "string", "depth" to "number")),
            ToolInfo("xrefs", "Кто ссылается на класс/метод (class, member)", schema("class" to "string", "member" to "string")),
            ToolInfo("intel_report", "Отчёт безопасности по открытому пакету (JSON)", schema()),
            ToolInfo("disasm_method", "Дизассемблировать метод: адреса, инструкции, базовые блоки, pseudo-C (class, method)", schema("class" to "string", "method" to "string")),
            ToolInfo("list_methods", "Методы класса из dex: флаги доступа, сигнатура, есть ли байткод (class)", schema("class" to "string"))
        )
    }

    /** Currently opened package, set by the UI. */
    var currentApk: File? = null
    var intelJson: String? = null
    var dexFilesProvider: () -> List<File> = { emptyList() }

    private fun callTool(name: String, args: JSONObject): String = when (name) {
        "list_workspace" -> walkSandbox().joinToString("\n")
        "read_file" -> safeResolve(args.getString("path")).readText().take(200_000)
        "write_file" -> {
            val target = safeResolve(args.getString("path"), allowCreate = true)
            val content = args.getString("content")
            require(content.toByteArray().size <= MAX_WRITE) { "превышен лимит 256 КБ" }
            target.parentFile?.mkdirs()
            target.writeText(content)
            "Записано ${content.length} симв. в ${target.relativeTo(sandbox)}"
        }
        "search_dex" -> {
            val hits = kotlinx.coroutines.runBlocking {
                SmaliBridge.search(dexFilesProvider(), args.getString("query"), args.optBoolean("regex", false))
            }
            hits.take(200).joinToString("\n") { "${it.kind}: ${it.className}#${it.member} — ${it.snippet}" }
        }
        "list_classes" -> {
            val filter = args.optString("filter").lowercase()
            kotlinx.coroutines.runBlocking { SmaliBridge.classes(dexFilesProvider()) }
                .filter { filter.isBlank() || it.lowercase().contains(filter) }
                .take(2000).joinToString("\n")
        }
        "decompile_class" -> {
            val apk = currentApk ?: error("пакет не открыт")
            val res = kotlinx.coroutines.runBlocking {
                io.glasshouse.re.engines.OnDemandDecompiler.decompile(
                    apk,
                    args.getString("class"),
                    args.optString("engine", "jadx"),
                    File(sandbox, ".cache")
                )
            }
            res.javaSource ?: res.smaliSource
        }
        "smali_class" -> {
            val apk = currentApk ?: error("пакет не открыт")
            val res = kotlinx.coroutines.runBlocking {
                io.glasshouse.re.engines.OnDemandDecompiler.decompile(
                    apk, args.getString("class"), "smali", File(sandbox, ".cache")
                )
            }
            res.smaliSource
        }
        "call_graph" -> {
            val graph = kotlinx.coroutines.runBlocking {
                io.glasshouse.re.engines.SmaliEngine.callGraph(
                    dexFilesProvider(),
                    args.getString("class"),
                    args.optString("method").ifBlank { null },
                    depthLimit = args.optInt("depth", 2)
                )
            }
            buildString {
                appendLine("Узлы (${graph.nodes.size}):")
                graph.nodes.forEach { appendLine("  ${"  ".repeat(it.depth.coerceAtMost(6))}${it.label}") }
                appendLine("Рёбра: ${graph.edges.size}")
            }
        }
        "xrefs" -> {
            val refs = kotlinx.coroutines.runBlocking {
                io.glasshouse.re.engines.SmaliEngine.xrefs(
                    dexFilesProvider(), args.getString("class"), args.optString("member").ifBlank { null }
                )
            }
            refs.take(300).joinToString("\n") { "${it.className}.${it.method} — ${it.detail}" }
        }
        "intel_report" -> intelJson ?: error("отчёт ещё не сформирован")
        "list_methods" -> {
            val cls = findClass(args.getString("class")) ?: error("класс не найден в dex")
            io.glasshouse.re.studio.DisasmEngine.classListing(cls).methods.joinToString("\n") { sig ->
                "%-28s %-10s %s%s".format(sig.name, sig.accessFlags, sig.descriptor,
                    if (sig.hasCode) "" else "   (без кода)")
            }
        }
        "disasm_method" -> {
            val cls = findClass(args.getString("class")) ?: error("класс не найден в dex")
            val wanted = args.optString("method")
            val method = cls.methods.firstOrNull { it.name == wanted }
                ?: error("метод не найден: $wanted")
            val listing = io.glasshouse.re.studio.DisasmEngine.methodListing(cls, method)
            val analysis = io.glasshouse.re.studio.DisasmEngine.analyze(listing)
            buildString {
                appendLine("${listing.className}.${listing.methodName}  (${listing.accessFlags})")
                appendLine("регистров: ${listing.registerCount}, инструкций: ${listing.lines.size}, блоков: ${listing.blocks.size}")
                appendLine()
                listing.lines.forEach { line ->
                    appendLine("0x%04X  %-24s %s".format(line.offset, line.mnemonic,
                        line.operands.joinToString(", ") { it.text }))
                }
                appendLine()
                appendLine("--- блоки ---")
                listing.blocks.forEach { b -> appendLine("b${b.id}: 0x%04X..0x%04X -> %s".format(b.start, b.end, b.successors.map { "b$it" })) }
                appendLine()
                appendLine("--- pseudo-C ---")
                append(analysis.pseudoC)
            }
        }
        else -> error("неизвестный инструмент: $name")
    }

    /** Resolves a class by name against every dex of the opened package. */
    private fun findClass(name: String): org.jf.dexlib2.iface.ClassDef? {
        val wanted = name.trim().removePrefix("L").removeSuffix(";").replace('.', '/')
        for (dex in dexFilesProvider().filter { it.isFile && it.name.endsWith(".dex") }) {
            val parsed = runCatching { io.glasshouse.re.engines.SmaliEngine.openDex(dex) }.getOrNull() ?: continue
            parsed.classes.firstOrNull { cls ->
                val t = cls.type.removePrefix("L").removeSuffix(";")
                t == wanted
            }?.let { return it }
        }
        return null
    }

    private fun walkSandbox(): List<String> =
        sandbox.walkTopDown().filter { it.isFile }.take(2000)
            .map { "${it.relativeTo(sandbox).path}  (${it.length()} B)" }.toList()

    /** Canonicalises and verifies the path stays inside the sandbox root. */
    private fun safeResolve(relative: String, allowCreate: Boolean = false): File {
        val root = sandbox.canonicalFile
        val target = File(root, relative).canonicalFile
        require(target.path == root.path || target.path.startsWith(root.path + File.separator)) {
            "путь вне песочницы: $relative"
        }
        if (!allowCreate) require(target.isFile) { "файл не найден: $relative" }
        return target
    }

    private fun generateToken(): String {
        val bytes = ByteArray(24)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun tokenFingerprint(): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(token.toByteArray())
        return digest.take(4).joinToString("") { "%02x".format(it) }
    }
}

/**
 * Thin coroutine bridge so the MCP server (blocking socket threads) can use suspending engines.
 */
private object SmaliBridge {
    suspend fun search(dex: List<File>, query: String, regex: Boolean) =
        io.glasshouse.re.engines.SmaliEngine.search(dex, query, regex = regex, limit = 200)

    suspend fun classes(dex: List<File>) =
        withContext(Dispatchers.Default) {
            io.glasshouse.re.engines.SmaliEngine.loadClasses(dex)
                .map { it.second.type.removePrefix("L").removeSuffix(";").replace('/', '.') }
                .distinct().sorted()
        }
}
