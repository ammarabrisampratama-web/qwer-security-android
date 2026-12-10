package com.example.data.crypto

import android.util.Base64
import com.example.domain.model.HashOutput
import com.example.domain.model.JwtAuditResult
import com.example.domain.model.JwtFinding
import com.example.domain.model.PasswordAuditResult
import com.example.domain.model.Severity
import org.json.JSONObject
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.log2

class CryptoSecurityLab {

    private val secureRandom = SecureRandom()

    fun auditJwt(rawToken: String): JwtAuditResult {
        val trimmed = rawToken.trim()
        val parts = trimmed.split(".")
        if (parts.size < 2 || parts.size > 3) {
            return JwtAuditResult(
                validStructure = false,
                headerJson = "",
                payloadJson = "",
                signatureHexPreview = "",
                algorithm = "INVALID",
                issuer = null,
                subject = null,
                expiresAtFormatted = null,
                isExpired = null,
                findings = listOf(
                    JwtFinding(
                        title = "Format JWT Tidak Valid",
                        severity = Severity.CRITICAL,
                        detail = "JWT harus terdiri dari 3 segmen Base64URL yang dipisahkan titik (header.payload.signature)."
                    )
                )
            )
        }

        return runCatching {
            val headerRaw = decodeBase64Url(parts[0])
            val payloadRaw = decodeBase64Url(parts[1])
            val headerJsonObj = JSONObject(headerRaw)
            val payloadJsonObj = JSONObject(payloadRaw)

            val alg = headerJsonObj.optString("alg", "none")
            val iss = payloadJsonObj.optString("iss").takeIf { it.isNotBlank() }
            val sub = payloadJsonObj.optString("sub").takeIf { it.isNotBlank() }
            val hasExp = payloadJsonObj.has("exp")
            val expSec = if (hasExp) payloadJsonObj.optLong("exp", -1L) else -1L
            val nowSec = System.currentTimeMillis() / 1000L
            val isExpired = if (expSec > 0) expSec < nowSec else null

            val expFormatted = if (expSec > 0) {
                val fmt = SimpleDateFormat("dd MMM yyyy HH:mm:ss", Locale.US)
                fmt.format(Date(expSec * 1000L))
            } else {
                null
            }

            val sigPreview = if (parts.size == 3 && parts[2].isNotBlank()) {
                val sigBytes = Base64.decode(parts[2], Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
                sigBytes.take(16).joinToString("") { "%02x".format(it) } + if (sigBytes.size > 16) "…" else ""
            } else {
                "(kosong)"
            }

            val findings = mutableListOf<JwtFinding>()
            if (alg.equals("none", ignoreCase = true)) {
                findings += JwtFinding(
                    title = "Kerentanan Kritis: alg = none",
                    severity = Severity.CRITICAL,
                    detail = "Token mengizinkan verifikasi tanpa tanda tangan kriptografis. Penyerang dapat memalsukan klaim apa pun!"
                )
            } else if (alg.startsWith("HS", ignoreCase = true)) {
                findings += JwtFinding(
                    title = "Algoritma Simetris ($alg)",
                    severity = Severity.MEDIUM,
                    detail = "Pastikan secret HMAC memiliki entropi >= 256-bit untuk mencegah brute-force offline dan hindari kebingungan algoritma RS256->HS256."
                )
            } else {
                findings += JwtFinding(
                    title = "Algoritma Asimetris ($alg)",
                    severity = Severity.PASS,
                    detail = "Menggunakan tanda tangan asimetris modern. Tetap validasi header 'alg' dan 'kid' di sisi server."
                )
            }

            if (parts.size == 2 || parts.getOrNull(2).isNullOrBlank()) {
                findings += JwtFinding(
                    title = "Signature Hilang",
                    severity = Severity.CRITICAL,
                    detail = "Segmen tanda tangan kosong; token tidak terlindungi integritasnya."
                )
            }

            if (!hasExp) {
                findings += JwtFinding(
                    title = "Klaim Kedaluwarsa (exp) Tidak Ada",
                    severity = Severity.HIGH,
                    detail = "Token tanpa 'exp' berlaku selamanya jika bocor. Tambahkan TTL singkat (misal 15 menit)."
                )
            } else if (isExpired == true) {
                findings += JwtFinding(
                    title = "Token Sudah Kedaluwarsa",
                    severity = Severity.MEDIUM,
                    detail = "Waktu exp ($expFormatted) telah lewat. Server wajib menolak token ini."
                )
            } else {
                findings += JwtFinding(
                    title = "Masa Berlaku Token Valid",
                    severity = Severity.PASS,
                    detail = "Kedaluwarsa pada $expFormatted."
                )
            }

            val sensitiveKeys = listOf("password", "secret", "pin", "nik", "credit_card", "token")
            val exposedKeys = sensitiveKeys.filter { payloadRaw.contains("\"$it\"", ignoreCase = true) }
            if (exposedKeys.isNotEmpty()) {
                findings += JwtFinding(
                    title = "Potensi Data Sensitif di Payload",
                    severity = Severity.HIGH,
                    detail = "Payload JWT hanya di-encode Base64URL (tidak terenkripsi). Ditemukan kunci sensitif: ${exposedKeys.joinToString()}."
                )
            }

            JwtAuditResult(
                validStructure = true,
                headerJson = headerJsonObj.toString(2),
                payloadJson = payloadJsonObj.toString(2),
                signatureHexPreview = sigPreview,
                algorithm = alg,
                issuer = iss,
                subject = sub,
                expiresAtFormatted = expFormatted,
                isExpired = isExpired,
                findings = findings
            )
        }.getOrElse { err ->
            JwtAuditResult(
                validStructure = false,
                headerJson = "",
                payloadJson = "",
                signatureHexPreview = "",
                algorithm = "ERROR",
                issuer = null,
                subject = null,
                expiresAtFormatted = null,
                isExpired = null,
                findings = listOf(
                    JwtFinding(
                        title = "Gagal Mendekode JWT",
                        severity = Severity.HIGH,
                        detail = err.message ?: "Struktur Base64URL atau JSON tidak valid."
                    )
                )
            )
        }
    }

    fun computeHashes(input: String, hmacSecret: String): HashOutput {
        val bytes = input.toByteArray(StandardCharsets.UTF_8)
        return HashOutput(
            md5 = digestHex("MD5", bytes),
            sha1 = digestHex("SHA-1", bytes),
            sha256 = digestHex("SHA-256", bytes),
            sha512 = digestHex("SHA-512", bytes),
            hmacSha256 = if (hmacSecret.isNotEmpty()) computeHmacSha256(bytes, hmacSecret) else null
        )
    }

    fun auditPassword(password: String): PasswordAuditResult {
        if (password.isEmpty()) {
            return PasswordAuditResult(
                length = 0,
                entropyBits = 0.0,
                strengthLabel = "KOSONG",
                crackTimeEstimate = "-",
                charsetSize = 0,
                hasLower = false,
                hasUpper = false,
                hasDigit = false,
                hasSymbol = false,
                recommendations = listOf("Masukkan kata sandi atau kunci API untuk mengaudit entropi.")
            )
        }

        val hasLower = password.any { it.isLowerCase() }
        val hasUpper = password.any { it.isUpperCase() }
        val hasDigit = password.any { it.isDigit() }
        val hasSymbol = password.any { !it.isLetterOrDigit() }

        var pool = 0
        if (hasLower) pool += 26
        if (hasUpper) pool += 26
        if (hasDigit) pool += 10
        if (hasSymbol) pool += 33
        if (pool == 0) pool = 26

        val shannonEntropyPerChar = calculateShannonPerChar(password)
        val theoreticalBits = password.length * log2(pool.toDouble())
        val effectiveBits = minOf(theoreticalBits, shannonEntropyPerChar * password.length * 1.35)
            .coerceAtLeast(if (password.toSet().size == 1) 4.0 else shannonEntropyPerChar * password.length)

        val strengthLabel = when {
            effectiveBits < 35 -> "SANGAT LEMAH"
            effectiveBits < 55 -> "LEMAH"
            effectiveBits < 75 -> "CUKUP"
            effectiveBits < 100 -> "KUAT"
            else -> "STANDAR MILITER"
        }

        val guessesPerSec = 1e10 // Offline GPU cluster ~10B/s
        val seconds = Math.pow(2.0, effectiveBits) / guessesPerSec / 2.0
        val crackEstimate = formatDuration(seconds)

        val recs = mutableListOf<String>()
        if (password.length < 14) recs += "Gunakan minimal 14–16 karakter untuk ketahanan jangka panjang."
        if (!hasUpper) recs += "Tambahkan huruf kapital."
        if (!hasDigit) recs += "Tambahkan angka acak."
        if (!hasSymbol) recs += "Tambahkan simbol khusus (!@#\$%^&*)."
        if (password.toSet().size < password.length * 0.6) recs += "Kurangi pengulangan karakter yang sama."
        if (recs.isEmpty()) recs += "Entropi sangat baik; simpan menggunakan password manager / vault terenkripsi."

        return PasswordAuditResult(
            length = password.length,
            entropyBits = effectiveBits,
            strengthLabel = strengthLabel,
            crackTimeEstimate = crackEstimate,
            charsetSize = pool,
            hasLower = hasLower,
            hasUpper = hasUpper,
            hasDigit = hasDigit,
            hasSymbol = hasSymbol,
            recommendations = recs
        )
    }

    fun generateSecureToken(length: Int = 24): String {
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#\$%^&*-_"
        return buildString(length) {
            repeat(length) {
                append(alphabet[secureRandom.nextInt(alphabet.length)])
            }
        }
    }

    fun encodeBase64(input: String): String =
        Base64.encodeToString(input.toByteArray(StandardCharsets.UTF_8), Base64.NO_WRAP)

    fun decodeBase64(input: String): String = runCatching {
        val normalized = input.trim().replace('-', '+').replace('_', '/')
        val padded = normalized.padEnd(((normalized.length + 3) / 4) * 4, '=')
        String(Base64.decode(padded, Base64.DEFAULT), StandardCharsets.UTF_8)
    }.getOrElse { "Error: Input Base64 tidak valid" }

    fun encodeUrl(input: String): String = URLEncoder.encode(input, "UTF-8")

    fun decodeUrl(input: String): String = runCatching {
        URLDecoder.decode(input, "UTF-8")
    }.getOrElse { "Error: Input URL tidak valid" }

    fun encodeHex(input: String): String =
        input.toByteArray(StandardCharsets.UTF_8).joinToString("") { "%02x".format(it) }

    fun decodeHex(input: String): String = runCatching {
        val clean = input.replace("\\s".toRegex(), "")
        require(clean.length % 2 == 0)
        val bytes = clean.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        String(bytes, StandardCharsets.UTF_8)
    }.getOrElse { "Error: Input Hex tidak valid" }

    fun rot13(input: String): String = buildString(input.length) {
        for (ch in input) {
            when (ch) {
                in 'a'..'z' -> append((((ch - 'a') + 13) % 26 + 'a'.code).toChar())
                in 'A'..'Z' -> append((((ch - 'A') + 13) % 26 + 'A'.code).toChar())
                else -> append(ch)
            }
        }
    }

    private fun decodeBase64Url(segment: String): String {
        val bytes = Base64.decode(segment, Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
        return String(bytes, StandardCharsets.UTF_8)
    }

    private fun digestHex(algorithm: String, data: ByteArray): String {
        val digest = MessageDigest.getInstance(algorithm).digest(data)
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun computeHmacSha256(data: ByteArray, secret: String): String {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(StandardCharsets.UTF_8), "HmacSHA256"))
        return mac.doFinal(data).joinToString("") { "%02x".format(it) }
    }

    private fun calculateShannonPerChar(input: String): Double {
        val freq = input.groupingBy { it }.eachCount()
        val len = input.length.toDouble()
        var entropy = 0.0
        for (count in freq.values) {
            val p = count / len
            entropy -= p * log2(p)
        }
        return entropy
    }

    private fun formatDuration(seconds: Double): String = when {
        seconds < 1 -> "< 1 detik (Instan)"
        seconds < 60 -> "${seconds.toInt()} detik"
        seconds < 3600 -> "${(seconds / 60).toInt()} menit"
        seconds < 86400 -> "${(seconds / 3600).toInt()} jam"
        seconds < 31536000 -> "${(seconds / 86400).toInt()} hari"
        seconds < 31536000.0 * 1000 -> "${(seconds / 31536000).toInt()} tahun"
        seconds < 31536000.0 * 1_000_000 -> "${(seconds / (31536000.0 * 1000)).toInt()} ribu tahun"
        else -> "> 1 juta tahun"
    }
}
