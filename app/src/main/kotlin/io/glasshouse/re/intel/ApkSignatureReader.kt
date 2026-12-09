/*
 * GLASSHOUSE — Android Reverse Engineering Suite
 * Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya
 * GPL-3.0-or-later
 */

package io.glasshouse.re.intel

import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.zip.ZipFile

/**
 * Reads the APK signing identity without any external tooling.
 *
 * Covers all three generations:
 *   • v1 (JAR signing) — certificate extracted from META-INF slash RSA, DSA or EC (PKCS#7)
 *   • v2/v3 (APK Signing Block) — signer certificate parsed out of the scheme block
 *   • v4 — detected by a sidecar .idsig file, not inside the APK
 *
 * This is what powers "did the publisher change between versions?".
 */
object ApkSignatureReader {

    const val ID_V2 = 0x7109871a
    private const val ID_V3: Int = 0xf05368c0.toInt()
    private const val MAGIC = "APK Sig Block 42"

    data class Info(
        val hasV1: Boolean,
        val hasV2: Boolean,
        val hasV3: Boolean,
        val hasV4: Boolean,
        val certificate: X509Certificate?
    ) {
        val sha256: String? get() = certificate?.let { sha256Hex(it.encoded) }
        val subject: String? get() = certificate?.subjectDN?.name
        val issuer: String? get() = certificate?.issuerDN?.name
        val isSelfSigned: Boolean
            get() = certificate != null && certificate.subjectDN.name == certificate.issuerDN.name
        val debugKey: Boolean
            get() = certificate?.let {
                it.subjectDN.name.contains("Android Debug", true) ||
                    it.issuerDN.name.contains("Android Debug", true)
            } ?: false
    }

    fun read(apk: File): Info {
        var v1 = false
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val e = entries.nextElement()
                if (e.isDirectory) continue
                if (e.name.startsWith("META-INF/") &&
                    (e.name.endsWith(".RSA") || e.name.endsWith(".DSA") || e.name.endsWith(".EC"))
                ) {
                    v1 = true
                    break
                }
            }
        }

        val bytes = runCatching { apk.readBytes() }.getOrNull()
        val block = bytes?.let { parseSigningBlock(it) } ?: SigningBlock(false, false, null)
        val hasV4 = File(apk.absolutePath + ".idsig").exists()

        val cert = block.certDer?.let { der ->
            runCatching {
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
            }.getOrNull()
        } ?: v1Certificate(apk)

        // Reading the whole file just for the signing block is wasteful for huge packages.
        runCatching { bytes?.fill(0) }

        return Info(v1, block.v2, block.v3, hasV4, cert)
    }

    fun signerSha256(apk: File): String? = read(apk).sha256

    private data class SigningBlock(val v2: Boolean, val v3: Boolean, val certDer: ByteArray?)

    private fun v1Certificate(apk: File): X509Certificate? = runCatching {
        ZipFile(apk).use { zip ->
            val e = zip.entries().asSequence().firstOrNull {
                !it.isDirectory && it.name.startsWith("META-INF/") &&
                    (it.name.endsWith(".RSA") || it.name.endsWith(".DSA") || it.name.endsWith(".EC"))
            } ?: return@use null
            zip.getInputStream(e).use { input ->
                CertificateFactory.getInstance("X.509").generateCertificate(input) as X509Certificate
            }
        }
    }.getOrNull()

    private fun parseSigningBlock(bytes: ByteArray): SigningBlock {
        val magic = MAGIC.toByteArray(Charsets.US_ASCII)
        val magicIdx = lastIndexOf(bytes, magic)
        if (magicIdx < 24) return SigningBlock(false, false, null)

        // Layout: [u8 size][pairs…][u8 size][16-byte magic]
        // The trailing size field sits right before the magic and counts everything after the
        // leading size field, so the block starts at magicEnd - size - 8.
        val magicEnd = magicIdx + magic.size
        val sizeAt = magicIdx - 8
        val blockSize = readLongLe(bytes, sizeAt).toInt()
        val blockStart = magicEnd - blockSize - 8
        if (blockStart < 0 || blockStart > sizeAt) return SigningBlock(false, false, null)

        var offset = blockStart + 8
        var v2 = false
        var v3 = false
        var v2Cert: ByteArray? = null
        var v3Cert: ByteArray? = null

        while (offset + 12 <= sizeAt) {
            val pairLen = readLongLe(bytes, offset).toInt()
            if (pairLen <= 4) break
            val id = readIntLe(bytes, offset + 8)
            val valueStart = offset + 12
            val valueEnd = (offset + 8 + pairLen).coerceAtMost(sizeAt)
            if (valueEnd > valueStart) {
                when (id) {
                    ID_V2 -> {
                        v2 = true
                        v2Cert = firstCert(bytes, valueStart, valueEnd)
                    }
                    ID_V3 -> {
                        v3 = true
                        v3Cert = firstCert(bytes, valueStart, valueEnd)
                    }
                }
            }
            offset += 8 + pairLen
        }
        return SigningBlock(v2, v3, v3Cert ?: v2Cert)
    }

    /**
     * v2/v3 value: length-prefixed signers; each signer = signed data + signatures + public key.
     * Signed data = digests | certificates | attributes — we need the first certificate.
     */
    private fun firstCert(bytes: ByteArray, start: Int, end: Int): ByteArray? {
        var p = start
        val signersLen = readIntLe(bytes, p)
        p += 4
        val signersEnd = (p + signersLen).coerceAtMost(end)
        if (signersLen <= 0 || p >= signersEnd) return null

        val signerLen = readIntLe(bytes, p)
        p += 4
        val signerEnd = (p + signerLen).coerceAtMost(signersEnd)

        val signedLen = readIntLe(bytes, p)
        p += 4
        val signedEnd = (p + signedLen).coerceAtMost(signerEnd)
        if (signedLen <= 0 || p >= signedEnd) return null

        val digestsLen = readIntLe(bytes, p)
        p += 4 + digestsLen
        if (p + 4 > signedEnd) return null

        val certsLen = readIntLe(bytes, p)
        p += 4
        val certsEnd = (p + certsLen).coerceAtMost(signedEnd)
        if (certsLen <= 0 || p >= certsEnd) return null

        val certLen = readIntLe(bytes, p)
        p += 4
        if (certLen <= 0 || p + certLen > certsEnd) return null
        return bytes.copyOfRange(p, p + certLen)
    }

    private fun lastIndexOf(haystack: ByteArray, needle: ByteArray): Int {
        if (needle.isEmpty() || haystack.size < needle.size) return -1
        outer@ for (i in haystack.size - needle.size downTo 0) {
            for (j in needle.indices) if (haystack[i + j] != needle[j]) continue@outer
            return i
        }
        return -1
    }

    private fun readIntLe(b: ByteArray, at: Int): Int {
        if (at + 4 > b.size) return 0
        return (b[at].toInt() and 0xFF) or
            ((b[at + 1].toInt() and 0xFF) shl 8) or
            ((b[at + 2].toInt() and 0xFF) shl 16) or
            ((b[at + 3].toInt() and 0xFF) shl 24)
    }

    private fun readLongLe(b: ByteArray, at: Int): Long {
        if (at + 8 > b.size) return 0L
        var v = 0L
        for (i in 7 downTo 0) v = (v shl 8) or (b[at + i].toLong() and 0xFF)
        return v
    }

    fun sha256Hex(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        return digest.joinToString("") { "%02X".format(it) }
    }
}
