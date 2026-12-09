/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.intel

import android.content.Context
import com.reandroid.apk.ApkModule
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import com.reandroid.arsc.chunk.xml.ResXmlElement
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.File
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.TimeUnit
import java.util.zip.ZipFile
import kotlin.coroutines.coroutineContext

/**
 * GLASSHOUSE Intel: turns an APK into an actionable security/behaviour report.
 *
 * Everything here is static analysis — the package is never installed or executed.
 * Stages: archive → manifest → dex strings → native strings → secrets → endpoints
 *         → SDK fingerprints → signature → rules.
 */
object ApkIntelAnalyzer {

    private const val MAX_UNIQUE_STRINGS = 180_000
    private const val MIN_STRING_LEN = 5
    private const val MAX_STRING_LEN = 400

    private val URL_REGEX = Regex(
        """(?i)\b(https?)://([A-Za-z0-9._~%\-]+(?::\d{1,5})?)(/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]*)?"""
    )
    private val HOST_REGEX = Regex(
        """(?i)\b((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|app|dev|xyz|ru|su|cn|info|biz|me|co|site|online|top|club|shop|cloud|tech|space|live|pro|link|ws|cc|tk|ml|ga|gq|to|onion|local|internal))\b"""
    )

    suspend fun analyze(
        context: Context? = null,
        file: File,
        fallbackLabel: String = "",
        onProgress: (IntelProgress) -> Unit = {}
    ): IntelReport = withContext(Dispatchers.IO) {
        val started = System.currentTimeMillis()
        val stages = 9
        fun stage(index: Int, name: String) = onProgress(IntelProgress.Stage(name, index, stages))

        try {
            require(file.exists()) { "Файл не найден: ${file.absolutePath}" }

            /* ------------------------------------------------ 1. archive -------- */
            stage(1, "Разбор архива")
            val archive = inspectArchive(file)
            onProgress(IntelProgress.Message("Найдено ${archive.entries} записей, dex: ${archive.dexEntries.size}, .so: ${archive.nativeEntries.size}"))

            /* ----------------------------------------------- 2. manifest -------- */
            stage(2, "Анализ манифеста")
            var module: ApkModule? = null
            val manifestInfo = try {
                module = ApkModule.loadApkFile(file)
                parseManifest(module)
            } catch (t: Throwable) {
                onProgress(IntelProgress.Message("Манифест не разобран: ${t.message}"))
                null
            }

            /* --------------------------------------------- 3. dex strings ------- */
            stage(3, "Извлечение строк DEX")
            coroutineContext.ensureActive()
            val dexStrings = LinkedHashSet<String>()
            archive.dexBytes(file).forEachIndexed { index, bytes ->
                coroutineContext.ensureActive()
                extractAsciiStrings(bytes, dexStrings)
                onProgress(IntelProgress.Message("dex #${index + 1}: ${dexStrings.size} строк"))
                bytes.fill(0)
            }

            /* ------------------------------------------ 4. native strings ------- */
            stage(4, "Анализ нативных библиотек")
            coroutineContext.ensureActive()
            val nativeStrings = LinkedHashSet<String>()
            archive.nativeBytes(file).forEach { (name, bytes) ->
                coroutineContext.ensureActive()
                extractAsciiStrings(bytes, nativeStrings)
                bytes.fill(0)
                onProgress(IntelProgress.Message("Просканировано $name"))
            }

            val allStrings = LinkedHashSet<String>(dexStrings.size + nativeStrings.size)
            allStrings.addAll(dexStrings)
            allStrings.addAll(nativeStrings)
            dexStrings.clear()
            nativeStrings.clear()

            /* ------------------------------------------------ 5. secrets ------- */
            stage(5, "Поиск секретов")
            coroutineContext.ensureActive()
            val secrets = findSecrets(allStrings, nativeStringsCount = 0)

            /* ---------------------------------------------- 6. endpoints ------- */
            stage(6, "Карта сетевых эндпоинтов")
            coroutineContext.ensureActive()
            val endpoints = buildEndpoints(allStrings)

            /* -------------------------------------------------- 7. SDKs -------- */
            stage(7, "Определение сторонних SDK")
            coroutineContext.ensureActive()
            val sdks = detectSdks(allStrings)

            /* ---------------------------------------------- 8. signature ------- */
            stage(8, "Проверка подписи")
            coroutineContext.ensureActive()
            val signature = runCatching { inspectSignature(file) }.getOrNull()

            /* --------------------------------------------- 9. rule engine ------ */
            stage(9, "Формирование вердикта")
            coroutineContext.ensureActive()
            val findings = buildFindings(
                manifest = manifestInfo,
                signature = signature,
                secrets = secrets,
                endpoints = endpoints,
                sdks = sdks,
                archive = archive,
                allStrings = allStrings
            )

            val classCount = estimateClassCount(allStrings)
            val report = IntelReport(
                packageName = manifestInfo?.packageName ?: archive.guessPackageFromPath(file),
                label = manifestInfo?.label ?: fallbackLabel.ifBlank { file.name },
                versionName = manifestInfo?.versionName ?: "",
                versionCode = manifestInfo?.versionCode ?: 0L,
                minSdk = manifestInfo?.minSdk ?: 0,
                targetSdk = manifestInfo?.targetSdk ?: 0,
                compileSdk = manifestInfo?.compileSdk ?: 0,
                fileSizeBytes = file.length(),
                dexCount = archive.dexEntries.size,
                classCount = classCount,
                nativeLibs = archive.nativeEntries.map { it.substringAfterLast('/') },
                abis = archive.abis,
                permissions = manifestInfo?.permissions ?: emptyList(),
                components = manifestInfo?.components ?: emptyList(),
                signature = signature,
                findings = findings.sortedByDescending { it.severity.weight },
                sdks = sdks,
                secrets = secrets,
                endpoints = endpoints,
                durationMs = System.currentTimeMillis() - started
            )

            runCatching { module?.close() }
            onProgress(IntelProgress.Done(report))
            report
        } catch (t: Throwable) {
            onProgress(IntelProgress.Failed(t.message ?: t.javaClass.simpleName))
            throw t
        }
    }

    /* ===================================================================== */
    /* 1. Archive                                                            */
    /* ===================================================================== */

    private data class ArchiveFacts(
        val entries: Int,
        val dexEntries: List<String>,
        val nativeEntries: List<String>,
        val abis: List<String>,
        val hasSignatureBlockV2: Boolean,
        val hasSignatureBlockV3: Boolean,
        val hasV1Meta: Boolean
    ) {
        fun dexBytes(file: File): List<ByteArray> = readEntries(file, dexEntries)
        fun nativeBytes(file: File): List<Pair<String, ByteArray>> = readEntriesNamed(file, nativeEntries)

        private fun readEntries(file: File, names: List<String>): List<ByteArray> =
            readEntriesNamed(file, names).map { it.second }

        private fun readEntriesNamed(file: File, names: List<String>): List<Pair<String, ByteArray>> {
            if (names.isEmpty()) return emptyList()
            val out = ArrayList<Pair<String, ByteArray>>(names.size)
            ZipFile(file).use { zip ->
                names.forEach { name ->
                    val entry = zip.getEntry(name) ?: return@forEach
                    if (entry.size > 64L * 1024 * 1024) return@forEach
                    zip.getInputStream(entry).use { input -> out.add(name to input.readBytes()) }
                }
            }
            return out
        }

        fun guessPackageFromPath(file: File): String = file.nameWithoutExtension
    }

    private fun inspectArchive(file: File): ArchiveFacts {
        val dex = ArrayList<String>()
        val native = ArrayList<String>()
        val abis = LinkedHashSet<String>()
        var entries = 0
        var hasV1 = false
        ZipFile(file).use { zip ->
            val e = zip.entries()
            while (e.hasMoreElements()) {
                val entry = e.nextElement()
                if (entry.isDirectory) continue
                entries++
                val name = entry.name
                when {
                    name.matches(Regex("""classes\d*\.dex""")) -> dex.add(name)
                    name.startsWith("lib/") && name.endsWith(".so") -> {
                        native.add(name)
                        name.split('/').getOrNull(1)?.let { abis.add(it) }
                    }
                    name.startsWith("META-INF/") && (name.endsWith(".RSA") || name.endsWith(".DSA") || name.endsWith(".EC")) -> hasV1 = true
                }
            }
        }
        dex.sortBy { it.length }
        val sig = runCatching { ApkSignatureReader.read(file) }.getOrNull()
        return ArchiveFacts(
            entries = entries,
            dexEntries = dex,
            nativeEntries = native,
            abis = abis.toList(),
            hasSignatureBlockV2 = sig?.hasV2 ?: false,
            hasSignatureBlockV3 = sig?.hasV3 ?: false,
            hasV1Meta = hasV1
        )
    }

    /* ===================================================================== */
    /* 2. Manifest                                                           */
    /* ===================================================================== */

    private data class ManifestFacts(
        val packageName: String?,
        val label: String?,
        val versionName: String?,
        val versionCode: Long?,
        val minSdk: Int?,
        val targetSdk: Int?,
        val compileSdk: Int?,
        val debuggable: Boolean,
        val allowBackup: Boolean,
        val cleartext: Boolean,
        val networkSecurityConfig: String?,
        val extractNativeLibs: Boolean?,
        val testOnly: Boolean,
        val permissions: List<PermissionInsight>,
        val components: List<ComponentInsight>,
        val mainActivity: String?,
        val hasAccessibilityService: Boolean,
        val hasDeviceAdmin: Boolean,
        val hasNotificationListener: Boolean
    )

    private fun parseManifest(module: ApkModule): ManifestFacts? {
        val manifest: AndroidManifestBlock = module.androidManifest ?: return null

        // AndroidManifestBlock computes resource-backed values (label, versionName) through the
        // resource table. The interface members are public; the getters above them differ per build,
        // so we always go through the contract and fall back to raw XML attributes.
        val m: com.reandroid.app.AndroidManifest = manifest
        val root = manifest.documentElement
        if (root == null) return null

        fun appElement(name: String) = runCatching { manifest.listApplicationElementsByTag(name) }
            .getOrNull().orEmpty()

        val pkg = runCatching { m.packageName }.getOrNull() ?: root.attr("package")
        val minSdk = runCatching { m.minSdkVersion?.toInt() }.getOrNull()
        val targetSdk = runCatching { m.targetSdkVersion?.toInt() }.getOrNull()
        val compileSdk = runCatching { m.compileSdkVersion?.toInt() }.getOrNull()
        val application = root.listElements("application").firstOrNull()

        // isDebuggable() lives on the concrete block, not on the interface.
        val debuggable = runCatching { manifest.isDebuggable }.getOrDefault(false)
        val extractNative: Boolean? = application?.attr("extractNativeLibs")?.toBooleanStrictOrNull()

        val allowBackup = application?.attr("allowBackup")?.toBooleanStrictOrNull() ?: true
        val cleartext = application?.attr("usesCleartextTraffic")?.toBooleanStrictOrNull() ?: false
        val nsc = application?.attr("networkSecurityConfig")
        val testOnly = root.attr("testOnly")?.toBooleanStrictOrNull() ?: false

        val perms: List<String> = manifest.usesPermissions?.toList()
            ?.takeIf { it.isNotEmpty() }
            ?: root.listElements("uses-permission").mapNotNull { it.attr("name") }

        val components = ArrayList<ComponentInsight>()

        val implicitExportApplies = (targetSdk ?: 0) < 31

        fun collect(kind: String, elements: List<ResXmlElement>, risk: String?) {
            elements.forEach { el ->
                val name = el.attr("name") ?: return@forEach
                val exportedAttr = el.attr("exported")?.toBooleanStrictOrNull()
                val hasFilters = el.listElements("intent-filter").isNotEmpty()
                val hasPerm = el.attr("permission") != null || el.attr("android:permission") != null
                // Before targetSdk 31 a component with intent filters was implicitly exported.
                val exported = exportedAttr ?: (hasFilters && implicitExportApplies)
                components.add(
                    ComponentInsight(
                        kind = kind,
                        name = name,
                        exported = exported,
                        hasPermission = hasPerm,
                        hasIntentFilters = hasFilters,
                        riskNote = when {
                            exported && !hasPerm -> risk
                            exported -> "Экспортирован, но защищён разрешением"
                            else -> null
                        }
                    )
                )
            }
        }

        collect("activity", appElement("activity"), "Экспортированная activity без разрешения — доступна другим приложениям")
        collect("activity-alias", appElement("activity-alias"), "Экспортированный alias без разрешения")
        collect("service", appElement("service"), "Экспортированный сервис без разрешения — возможен вызов извне")
        collect("receiver", appElement("receiver"), "Экспортированный receiver без разрешения — приём внешних интентов")
        collect("provider", appElement("provider"), "Экспортированный ContentProvider без разрешения — утечка данных")

        val accessibility = components.any {
            it.kind == "service" && (it.name.contains("Accessibility") || it.hasIntentFilters)
        }
        val deviceAdmin = components.any { it.kind == "receiver" && it.name.contains("DeviceAdmin") }
        val notifListener = components.any { it.name.contains("NotificationListener") }

        // Label is a resource reference; resolve it through the resource table when possible.
        val label = runCatching { manifest.applicationLabelString }.getOrNull()
            ?: resolveLabel(module, runCatching { manifest.applicationLabelReference?.toInt() }.getOrNull())
        val versionName = runCatching { m.versionName }.getOrNull()
        val versionCode = runCatching { m.versionCode?.toLong() }.getOrNull()
        val mainActivity = runCatching { m.mainActivityClassName }.getOrNull()

        return ManifestFacts(
            packageName = pkg,
            label = label,
            versionName = versionName,
            versionCode = versionCode,
            minSdk = minSdk,
            targetSdk = targetSdk,
            compileSdk = compileSdk,
            debuggable = debuggable,
            allowBackup = allowBackup,
            cleartext = cleartext,
            networkSecurityConfig = nsc,
            extractNativeLibs = extractNative,
            testOnly = testOnly,
            permissions = perms.distinct().map { IntelDb.permissionInsight(it) },
            components = components,
            mainActivity = mainActivity,
            hasAccessibilityService = accessibility,
            hasDeviceAdmin = deviceAdmin,
            hasNotificationListener = notifListener
        )
    }

    /** Resolves @string/... application label into readable text (default locale wins). */
    private fun resolveLabel(module: ApkModule, labelRef: Int?): String? {
        if (labelRef == null || labelRef == 0) return null
        return runCatching {
            val table = module.tableBlock ?: return@runCatching null
            val entry = table.getResource(labelRef) ?: return@runCatching null
            entry.stringValues?.asSequence()?.firstOrNull { it.isNotBlank() }
        }.getOrNull()
    }

    private fun ResXmlElement.attr(name: String): String? {
        val attrs = runCatching { getAttributes() }.getOrNull() ?: return null
        while (attrs.hasNext()) {
            val a = attrs.next()
            val attrName = runCatching { a.name }.getOrNull() ?: continue
            if (attrName.equals(name, ignoreCase = true) || attrName.equals("android:$name", ignoreCase = true)) {
                val v = runCatching { a.valueAsString }.getOrNull()
                    ?: runCatching { a.valueString }.getOrNull()
                    ?: runCatching { a.valueAsBoolean.toString() }.getOrNull()
                if (!v.isNullOrBlank() && !v.startsWith("@")) return v
            }
        }
        return null
    }

    /* ===================================================================== */
    /* 3./4. String extraction                                               */
    /* ===================================================================== */

    private fun extractAsciiStrings(bytes: ByteArray, out: MutableSet<String>) {
        val sb = StringBuilder(64)
        var i = 0
        while (i < bytes.size) {
            val b = bytes[i].toInt() and 0xFF
            if (b in 0x20..0x7E) {
                sb.append(b.toChar())
            } else {
                if (sb.length >= MIN_STRING_LEN) {
                    val s = if (sb.length > MAX_STRING_LEN) sb.substring(0, MAX_STRING_LEN) else sb.toString()
                    if (out.size < MAX_UNIQUE_STRINGS) out.add(s)
                }
                sb.setLength(0)
            }
            i++
        }
        if (sb.length >= MIN_STRING_LEN && out.size < MAX_UNIQUE_STRINGS) out.add(sb.toString())
    }

    private fun estimateClassCount(strings: Set<String>): Int {
        var count = 0
        strings.forEach { s ->
            if (s.length in 4..300 && s.startsWith("L") && s.endsWith(";") && s.count { it == '/' } >= 1) count++
        }
        return count
    }

    /* ===================================================================== */
    /* 5. Secrets                                                            */
    /* ===================================================================== */

    private fun findSecrets(strings: Set<String>, nativeStringsCount: Int): List<SecretInsight> {
        val found = LinkedHashMap<String, SecretInsight>()
        var budget = 0
        strings.forEach { s ->
            if (s.length < 8 || s.length > MAX_STRING_LEN) return@forEach
            // Class descriptors and framework constants produce endless false positives.
            if (s.startsWith("L") && s.contains('/') && s.endsWith(";")) return@forEach
            if (s.startsWith("android.") || s.startsWith("java.") || s.startsWith("kotlin.")) return@forEach
            if (budget > 60_000) return@forEach
            budget++
            for (pattern in IntelDb.SECRET_PATTERNS) {
                val match = pattern.regex.find(s) ?: continue
                val raw = match.value
                // Filter obvious false positives from library internals.
                if (raw.length < 12 && pattern.severity.weight >= 4) continue
                if (raw.contains("BEGIN PRIVATE KEY") && !s.contains("-----BEGIN")) continue
                val key = "${pattern.kind}:${raw.take(24)}"
                if (!found.containsKey(key)) {
                    found[key] = SecretInsight(
                        kind = pattern.kind,
                        value = raw,
                        masked = mask(raw, pattern.maskHint),
                        location = "dex/строка",
                        severity = pattern.severity
                    )
                }
            }
        }
        return found.values.toList()
    }

    private fun mask(value: String, hint: String): String {
        if (value.length <= 8) return value.take(2) + "•••"
        return value.take(6) + "…" + value.takeLast(4) + "  (" + value.length + " симв.)"
    }

    /* ===================================================================== */
    /* 6. Endpoints                                                          */
    /* ===================================================================== */

    private fun buildEndpoints(strings: Set<String>): List<EndpointInsight> {
        val acc = LinkedHashMap<String, EndpointInsight>()
        val hostCounts = LinkedHashMap<String, Int>()

        strings.forEach { s ->
            URL_REGEX.findAll(s).forEach { m ->
                val scheme = m.groupValues[1].lowercase()
                val hostPart = m.groupValues[2].lowercase().substringBefore(':')
                if (hostPart.isBlank() || hostPart.length < 4) return@forEach
                if (hostPart.startsWith("schemas.android") || hostPart.startsWith("www.w3.org")) return@forEach
                // XML namespaces and library docs are never interesting endpoints.
                if (hostPart.startsWith("xmlpull.org") || hostPart.startsWith("xml.org") ||
                    hostPart.startsWith("java.sun.com") || hostPart.startsWith("example.com") ||
                    hostPart.startsWith("localhost") || hostPart.startsWith("127.0.0.1")
                ) return@forEach
                val key = "$scheme://$hostPart"
                hostCounts[key] = (hostCounts[key] ?: 0) + 1
                val flags = ArrayList<String>()
                if (scheme == "http") flags.add("cleartext HTTP")
                IntelDb.SUSPICIOUS_HOSTS[hostPart]?.let { flags.add("подозрительный хост: $it") }
                IntelDb.TRACKER_HOST_HINTS[hostPart]?.let { flags.add("трекер: $it") }
                val prev = acc[key]
                acc[key] = EndpointInsight(
                    host = hostPart,
                    sample = m.value.take(160),
                    scheme = scheme,
                    count = (prev?.count ?: 0) + 1,
                    flags = flags.distinct()
                )
            }
            HOST_REGEX.findAll(s).forEach { m ->
                val host = m.value.lowercase()
                if (host.length < 6) return@forEach
                IntelDb.SUSPICIOUS_HOSTS[host]?.let {
                    val key = "host:$host"
                    val prev = acc[key]
                    acc[key] = EndpointInsight(
                        host = host,
                        sample = host,
                        scheme = "-",
                        count = (prev?.count ?: 0) + 1,
                        flags = listOf("подозрительный хост: $it")
                    )
                }
            }
        }
        return acc.values.sortedByDescending { it.count }.take(80)
    }

    /* ===================================================================== */
    /* 7. SDKs                                                               */
    /* ===================================================================== */

    private fun detectSdks(strings: Set<String>): List<SdkInsight> {
        val joined = StringBuilder()
        // Only class-descriptor-ish strings matter here.
        var n = 0
        strings.forEach { s ->
            if (n > 120_000) return@forEach
            if (s.startsWith("L") && s.contains('/')) {
                joined.append(s).append('\n'); n++
            }
        }
        val haystack = joined.toString()
        val result = ArrayList<SdkInsight>()
        IntelDb.SDK_FINGERPRINTS.forEach { fp ->
            var hits = 0
            fp.patterns.forEach { p ->
                var idx = haystack.indexOf(p)
                while (idx >= 0) {
                    hits++; idx = haystack.indexOf(p, idx + p.length)
                }
            }
            if (hits > 0) {
                result.add(SdkInsight(fp.name, fp.category, fp.patterns.first(), hits, fp.note))
            }
        }
        return result.sortedByDescending { it.hits }
    }

    /* ===================================================================== */
    /* 8. Signature                                                          */
    /* ===================================================================== */

    private fun inspectSignature(file: File): SignatureInsight? {
        val info = ApkSignatureReader.read(file)
        val cert = info.certificate
        val fmt = SimpleDateFormat("dd.MM.yyyy", Locale.US)
        val notAfterMs = cert?.notAfter?.time
        return SignatureInsight(
            schemeV1 = info.hasV1,
            schemeV2 = info.hasV2,
            schemeV3 = info.hasV3,
            schemeV4 = info.hasV4,
            subject = cert?.subjectDN?.name,
            issuer = cert?.issuerDN?.name,
            sha256 = info.sha256,
            notBefore = cert?.notBefore?.let { fmt.format(it) },
            notAfter = notAfterMs?.let { fmt.format(Date(it)) },
            isSelfSigned = info.isSelfSigned,
            daysValid = notAfterMs?.let { TimeUnit.MILLISECONDS.toDays(it - System.currentTimeMillis()) },
            debugKey = info.debugKey
        )
    }

    /* ===================================================================== */
    /* 9. Rules                                                              */
    /* ===================================================================== */

    private fun buildFindings(
        manifest: ManifestFacts?,
        signature: SignatureInsight?,
        secrets: List<SecretInsight>,
        endpoints: List<EndpointInsight>,
        sdks: List<SdkInsight>,
        archive: ArchiveFacts,
        allStrings: Set<String>
    ): List<IntelFinding> {
        val out = ArrayList<IntelFinding>()

        /* ---- manifest rules ---- */
        if (manifest != null) {
            if (manifest.debuggable) {
                out += IntelFinding(
                    id = "manifest.debuggable",
                    title = "Приложение собрано как debuggable",
                    detail = "android:debuggable=\"true\" позволяет подключаться отладчиком и выгружать данные процесса. Для релизной сборки это грубая ошибка.",
                    severity = Severity.HIGH,
                    source = IntelSource.MANIFEST,
                    evidence = listOf("application@debuggable=true"),
                    recommendation = "Пересобрать релиз без debuggable (buildTypes.release { debuggable false })."
                )
            }
            if (manifest.allowBackup) {
                out += IntelFinding(
                    id = "manifest.allowBackup",
                    title = "Разрешён бэкап данных приложения",
                    detail = "allowBackup=\"true\" (по умолчанию) позволяет выгрузить приватные данные через adb backup / облачный бэкап.",
                    severity = Severity.LOW,
                    source = IntelSource.MANIFEST,
                    evidence = listOf("application@allowBackup=true"),
                    recommendation = "Указать android:allowBackup=\"false\" и/или fullBackupContent."
                )
            }
            if (manifest.cleartext && manifest.permissions.any { it.shortName == "INTERNET" }) {
                out += IntelFinding(
                    id = "manifest.cleartext",
                    title = "Разрешён незашифрованный HTTP-трафик",
                    detail = "usesCleartextTraffic=\"true\": приложение может ходить по http:// без TLS, трафик читается в открытой сети.",
                    severity = Severity.MEDIUM,
                    source = IntelSource.MANIFEST,
                    evidence = listOf("application@usesCleartextTraffic=true"),
                    recommendation = "Включить networkSecurityConfig с cleartextTrafficPermitted=false."
                )
            }
            if (manifest.networkSecurityConfig == null && manifest.permissions.any { it.shortName == "INTERNET" }) {
                out += IntelFinding(
                    id = "manifest.noNsc",
                    title = "Нет networkSecurityConfig",
                    detail = "Политика TLS не задана явно — поведение зависит от targetSdk. Легко случайно разрешить cleartext или слабые cipher suites.",
                    severity = Severity.INFO,
                    source = IntelSource.MANIFEST,
                    recommendation = "Добавить android:networkSecurityConfig с pin-set при работе с чувствительными API."
                )
            }
            if (manifest.testOnly) {
                out += IntelFinding(
                    id = "manifest.testOnly",
                    title = "Флаг testOnly",
                    detail = "APK помечен как тестовый (android:testOnly=\"true\") — не предназначен для распространения.",
                    severity = Severity.MEDIUM,
                    source = IntelSource.MANIFEST,
                    evidence = listOf("manifest@testOnly=true")
                )
            }

            val media = manifest.permissions.map { it.shortName }.toSet()
            if (media.contains("RECEIVE_SMS") && media.contains("INTERNET")) {
                out += IntelFinding(
                    id = "perm.smsInternet",
                    title = "SMS + INTERNET: потенциальный перехват OTP",
                    detail = "Комбинация приёма SMS с доступом в сеть — типовой паттерн для кражи одноразовых кодов и отправки на сервер.",
                    severity = Severity.CRITICAL,
                    source = IntelSource.MANIFEST,
                    evidence = listOf("RECEIVE_SMS", "INTERNET"),
                    recommendation = "Если это не мессенджер/банк — удалить разрешение или проверить, куда уходят данные."
                )
            }
            if (media.contains("SYSTEM_ALERT_WINDOW")) {
                out += IntelFinding(
                    id = "perm.overlay",
                    title = "Оверлеи поверх других приложений",
                    detail = "SYSTEM_ALERT_WINDOW позволяет рисовать поверх чужих экранов — основа кликджекинга и фишинговых окон.",
                    severity = Severity.HIGH,
                    source = IntelSource.MANIFEST,
                    evidence = listOf("SYSTEM_ALERT_WINDOW")
                )
            }
            if (manifest.hasAccessibilityService) {
                out += IntelFinding(
                    id = "perm.accessibility",
                    title = "Используется Accessibility Service",
                    detail = "Служба доступности читает экран и может нажимать кнопки за пользователя. Вредоносные семейства используют её для авто-подтверждения переводов.",
                    severity = Severity.CRITICAL,
                    source = IntelSource.MANIFEST,
                    evidence = listOf("service с intent-filter/BIND_ACCESSIBILITY_SERVICE"),
                    recommendation = "Проверить, какие события обрабатываются, и не включена ли служба скрыто."
                )
            }
            if (manifest.hasDeviceAdmin) {
                out += IntelFinding(
                    id = "perm.deviceAdmin",
                    title = "Device Administrator",
                    detail = "Приложение просит права администратора устройства: блокировка, сброс, обход удаления.",
                    severity = Severity.HIGH,
                    source = IntelSource.MANIFEST
                )
            }
            if (manifest.hasNotificationListener) {
                out += IntelFinding(
                    id = "perm.notifListener",
                    title = "Доступ к уведомлениям",
                    detail = "Notification Listener читает все уведомления, включая коды подтверждения из банковских приложений.",
                    severity = Severity.HIGH,
                    source = IntelSource.MANIFEST
                )
            }
            val installPerm = media.contains("REQUEST_INSTALL_PACKAGES")
            if (installPerm) {
                out += IntelFinding(
                    id = "perm.installPackages",
                    title = "Может устанавливать APK",
                    detail = "REQUEST_INSTALL_PACKAGES используется дропперами: приложение скачивает и ставит дополнительный код.",
                    severity = Severity.MEDIUM,
                    source = IntelSource.MANIFEST
                )
            }
            if (media.contains("QUERY_ALL_PACKAGES")) {
                out += IntelFinding(
                    id = "perm.queryAll",
                    title = "Видит все установленные приложения",
                    detail = "QUERY_ALL_PACKAGES позволяет собрать список программ на устройстве (профилирование, таргетинг, детект песочниц).",
                    severity = Severity.LOW,
                    source = IntelSource.MANIFEST
                )
            }

            val exportedNoPerm = manifest.components.filter { it.exported && !it.hasPermission }
            if (exportedNoPerm.isNotEmpty()) {
                val dangerous = exportedNoPerm.filter { it.kind != "activity" }
                out += IntelFinding(
                    id = "components.exported",
                    title = "Экспортированные компоненты без разрешений",
                    detail = "Найдено ${exportedNoPerm.size} компонент(ов), доступных другим приложениям; из них не-activities: ${dangerous.size}.",
                    severity = if (dangerous.isNotEmpty()) Severity.MEDIUM else Severity.LOW,
                    source = IntelSource.MANIFEST,
                    evidence = exportedNoPerm.take(10).map { "${it.kind}: ${it.name}" },
                    recommendation = "Для неиспользуемых компонент выставить exported=\"false\" или защитить permission с protectionLevel=signature."
                )
            }

            if ((manifest.minSdk ?: 0) in 1..22) {
                out += IntelFinding(
                    id = "manifest.minSdkLow",
                    title = "Очень низкий minSdk (${manifest.minSdk})",
                    detail = "Поддержка API ≤22 означает отсутствие современных механизмов платформы и старые библиотеки с известными уязвимостями.",
                    severity = Severity.LOW,
                    source = IntelSource.MANIFEST
                )
            }
            if ((manifest.targetSdk ?: 0) in 1..30) {
                out += IntelFinding(
                    id = "manifest.targetSdkLow",
                    title = "Устаревший targetSdk (${manifest.targetSdk})",
                    detail = "targetSdk < 31 отключает часть современных ограничений платформы (экспорт компонент, pending intents, разрешения Bluetooth).",
                    severity = Severity.LOW,
                    source = IntelSource.MANIFEST,
                    recommendation = "Требовать targetSdk ≥ 34 для новых сборок."
                )
            }
        }

        /* ---- signature rules ---- */
        if (signature != null) {
            if (signature.debugKey) {
                out += IntelFinding(
                    id = "sig.debug",
                    title = "Подписано debug-ключом",
                    detail = "Сертификат содержит 'Android Debug' — сборка не предназначена для публикации и легко подменяется кем угодно.",
                    severity = Severity.HIGH,
                    source = IntelSource.SIGNATURE,
                    evidence = listOfNotNull(signature.subject)
                )
            }
            if (!signature.schemeV2 && !signature.schemeV3) {
                out += IntelFinding(
                    id = "sig.noV2",
                    title = "Только v1-подпись",
                    detail = "Отсутствует APK Signature Scheme v2/v3: целостность всего архива не защищена, возможны атаки 'Janus'-класса.",
                    severity = Severity.MEDIUM,
                    source = IntelSource.SIGNATURE
                )
            }
            val days = signature.daysValid
            if (days != null && days < 0) {
                out += IntelFinding(
                    id = "sig.expired",
                    title = "Сертификат подписи истёк",
                    detail = "Срок действия сертификата закончился ${signature.notAfter}. Android может отказаться устанавливать обновления.",
                    severity = Severity.MEDIUM,
                    source = IntelSource.SIGNATURE
                )
            }
            if (signature.isSelfSigned) {
                out += IntelFinding(
                    id = "sig.selfSigned",
                    title = "Самоподписанный сертификат",
                    detail = "Нормально для независимых разработчиков, но не подтверждает личность издателя. Сравнивайте SHA-256 между версиями.",
                    severity = Severity.INFO,
                    source = IntelSource.SIGNATURE,
                    evidence = signature.sha256?.let { listOf("SHA-256: $it") } ?: emptyList()
                )
            }
        } else {
            out += IntelFinding(
                id = "sig.none",
                title = "Не удалось извлечь сертификат",
                detail = "APK может быть не подписан или использовать нестандартную схему подписи.",
                severity = Severity.MEDIUM,
                source = IntelSource.SIGNATURE
            )
        }

        /* ---- secrets ---- */
        secrets.groupBy { it.severity }.forEach { (sev, list) ->
            list.take(6).forEach { secret ->
                out += IntelFinding(
                    id = "secret.${secret.kind}",
                    title = "Возможный секрет: ${secret.kind}",
                    detail = "В коде найдена строка, похожая на ${secret.kind.lowercase()}. Значение: ${secret.masked}",
                    severity = sev,
                    source = IntelSource.DEX,
                    evidence = listOf(secret.masked),
                    recommendation = "Убрать из клиента, ротировать ключ, перенести логику на сервер."
                )
            }
        }

        /* ---- endpoints ---- */
        val cleartext = endpoints.filter { it.scheme == "http" }
        if (cleartext.isNotEmpty()) {
            out += IntelFinding(
                id = "net.cleartext",
                title = "HTTP-эндпоинты без TLS",
                detail = "Найдено ${cleartext.size} хостов, к которым обращение идёт по http://.",
                severity = Severity.MEDIUM,
                source = IntelSource.DEX,
                evidence = cleartext.take(8).map { it.host },
                recommendation = "Перевести на HTTPS + certificate pinning."
            )
        }
        val suspiciousHosts = endpoints.filter { it.flags.any { f -> f.startsWith("подозрительный") } }
        if (suspiciousHosts.isNotEmpty()) {
            out += IntelFinding(
                id = "net.suspicious",
                title = "Подозрительные хосты в строках",
                detail = "Обнаружены домены, характерные для доставки конфигов/эксфильтрации: ${suspiciousHosts.joinToString { it.host }}",
                severity = Severity.HIGH,
                source = IntelSource.DEX,
                evidence = suspiciousHosts.take(8).map { it.sample }
            )
        }
        val trackers = sdks.filter { it.category.contains("Аналитика") || it.category.contains("Атрибуция") || it.category.contains("Реклама") }
        if (trackers.isNotEmpty()) {
            out += IntelFinding(
                id = "sdk.trackers",
                title = "Трекеры и рекламные SDK",
                detail = "Найдено ${trackers.size}: ${trackers.joinToString { it.name }}. Собирают события и идентификаторы устройства.",
                severity = Severity.INFO,
                source = IntelSource.DEX,
                evidence = trackers.take(10).map { "${it.name} (${it.category})" }
            )
        }

        /* ---- anti-analysis ---- */
        val anti = IntelDb.ANTI_ANALYSIS_SIGNALS.filter { (needle, _) ->
            allStrings.any { it.contains(needle, ignoreCase = true) }
        }
        if (anti.isNotEmpty()) {
            out += IntelFinding(
                id = "anti.analysis",
                title = "Признаки защиты от анализа",
                detail = "Пакет использует протекторы/антидебаг. Ожидайте обфускацию строк, шифрование DEX и проверки целостности.",
                severity = Severity.INFO,
                source = IntelSource.HEURISTIC,
                evidence = anti.map { it.second }.take(8)
            )
        }

        /* ---- natives ---- */
        if (archive.nativeEntries.isNotEmpty()) {
            val execHints = listOf("/system/bin/su", "busybox", "sh -c", "/system/xbin/su", "ptrace", "frida")
            val hits = execHints.filter { hint -> allStrings.any { it.contains(hint, ignoreCase = true) } }
            if (hits.isNotEmpty()) {
                out += IntelFinding(
                    id = "native.suspicious",
                    title = "Подозрительные строки в нативных библиотеках",
                    detail = "В .so найдены маркеры: ${hits.joinToString()}",
                    severity = Severity.MEDIUM,
                    source = IntelSource.NATIVE,
                    evidence = hits
                )
            }
        }

        return out
    }
}
