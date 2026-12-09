/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.intel

/**
 * Severity ladder used everywhere in the intel module. Ordered by weight so reports sort naturally.
 */
enum class Severity(val weight: Int, val label: String) {
    CRITICAL(5, "CRITICAL"),
    HIGH(4, "HIGH"),
    MEDIUM(3, "MEDIUM"),
    LOW(2, "LOW"),
    INFO(1, "INFO");

    companion object {
        fun weightOf(name: String?): Int = entries.firstOrNull { it.name.equals(name, true) }?.weight ?: 0
    }
}

/**
 * Where a finding came from: manifest, dex strings, native lib, signature, resources.
 */
enum class IntelSource { MANIFEST, DEX, NATIVE, SIGNATURE, RESOURCES, HEURISTIC }

/**
 * A single actionable observation about the analysed package.
 */
data class IntelFinding(
    val id: String,
    val title: String,
    val detail: String,
    val severity: Severity,
    val source: IntelSource,
    val evidence: List<String> = emptyList(),
    val recommendation: String? = null
)

/**
 * One permission and how dangerous it is considered (mirrors Android protection levels,
 * plus GLASSHOUSE's own "abused by malware" weighting).
 */
data class PermissionInsight(
    val name: String,
    val isDangerous: Boolean,
    val isSignature: Boolean,
    val isAbusedByMalware: Boolean,
    val reason: String
) {
    val shortName: String get() = name.substringAfterLast('.')

    /** Human readable protection level, Russian, for tables and exports. */
    val level: String
        get() = when {
            isAbusedByMalware -> "высокий (используется вредоносами)"
            isDangerous -> "опасное"
            isSignature -> "signature"
            else -> "обычное"
        }
}

/**
 * Declared component of the application.
 */
data class ComponentInsight(
    val kind: String, // activity | service | receiver | provider
    val name: String,
    val exported: Boolean,
    val hasPermission: Boolean,
    val hasIntentFilters: Boolean,
    val riskNote: String?
)

/**
 * Signature / certificate facts.
 */
data class SignatureInsight(
    val schemeV1: Boolean,
    val schemeV2: Boolean,
    val schemeV3: Boolean,
    val schemeV4: Boolean,
    val subject: String?,
    val issuer: String?,
    val sha256: String?,
    val notBefore: String?,
    val notAfter: String?,
    val isSelfSigned: Boolean,
    val daysValid: Long?,
    val debugKey: Boolean
)

/**
 * Third-party SDK / tracker detected in the package.
 */
data class SdkInsight(
    val name: String,
    val category: String,
    val packagePattern: String,
    val hits: Int,
    val note: String? = null
)

/**
 * Secret-like string found in dex/native/resources.
 */
data class SecretInsight(
    val kind: String,
    val value: String,
    val masked: String,
    val location: String,
    val severity: Severity
)

/**
 * A string that looks like an endpoint.
 */
data class EndpointInsight(
    val host: String,
    val sample: String,
    val scheme: String,
    val count: Int,
    val flags: List<String>
)

/**
 * Full report for one package.
 */
data class IntelReport(
    val packageName: String,
    val label: String,
    val versionName: String,
    val versionCode: Long,
    val minSdk: Int,
    val targetSdk: Int,
    val compileSdk: Int,
    val fileSizeBytes: Long,
    val dexCount: Int,
    val classCount: Int,
    val nativeLibs: List<String>,
    val abis: List<String>,
    val permissions: List<PermissionInsight>,
    val components: List<ComponentInsight>,
    val signature: SignatureInsight?,
    val findings: List<IntelFinding>,
    val sdks: List<SdkInsight>,
    val secrets: List<SecretInsight>,
    val endpoints: List<EndpointInsight>,
    val apkSignerIdentity: String? = null,
    val analyzedAt: Long = System.currentTimeMillis(),
    val durationMs: Long = 0
) {
    val criticalCount: Int get() = findings.count { it.severity == Severity.CRITICAL }
    val highCount: Int get() = findings.count { it.severity == Severity.HIGH }
    val mediumCount: Int get() = findings.count { it.severity == Severity.MEDIUM }
    val lowCount: Int get() = findings.count { it.severity == Severity.LOW }
    val infoCount: Int get() = findings.count { it.severity == Severity.INFO }
    val dangerousPermissions: List<PermissionInsight> get() = permissions.filter { it.isDangerous }
    val exportedComponents: List<ComponentInsight> get() = components.filter { it.exported }

    /**
     * Aggregate 0..100 score. 100 = clean, 0 = hostile. Deliberately harsh on critical items.
     */
    val riskScore: Int
        get() {
            var score = 100
            findings.forEach { f ->
                score -= when (f.severity) {
                    Severity.CRITICAL -> 18
                    Severity.HIGH -> 9
                    Severity.MEDIUM -> 4
                    Severity.LOW -> 1
                    Severity.INFO -> 0
                }
            }
            score -= dangerousPermissions.size.coerceAtMost(8) * 2
            score -= exportedComponents.count { !it.hasPermission && it.kind != "activity" }.coerceAtMost(5) * 2
            if (signature?.debugKey == true) score -= 15
            return score.coerceIn(0, 100)
        }

    val verdict: String
        get() = when {
            riskScore >= 85 -> "ОТНОСИТЕЛЬНО ЧИСТО"
            riskScore >= 65 -> "ЕСТЬ ЗАМЕЧАНИЯ"
            riskScore >= 40 -> "ПОВЫШЕННЫЙ РИСК"
            else -> "ВЫСОКИЙ РИСК"
        }
}

/**
 * Progress events emitted while the analyzer walks the archive.
 */
sealed interface IntelProgress {
    data class Stage(val name: String, val index: Int, val total: Int) : IntelProgress
    data class Message(val text: String) : IntelProgress
    data class Done(val report: IntelReport) : IntelProgress
    data class Failed(val error: String) : IntelProgress
}
