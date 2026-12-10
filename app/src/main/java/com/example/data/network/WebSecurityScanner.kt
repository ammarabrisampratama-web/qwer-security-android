package com.example.data.network

import com.example.domain.model.ApiProbeFinding
import com.example.domain.model.ApiProbeResult
import com.example.domain.model.CookieSecurityInfo
import com.example.domain.model.CorsAuditInfo
import com.example.domain.model.DisclosureFilesInfo
import com.example.domain.model.ExecutiveSummary
import com.example.domain.model.HeaderCheckResult
import com.example.domain.model.RedirectHop
import com.example.domain.model.ScoreMatrix
import com.example.domain.model.Severity
import com.example.domain.model.TechStackItem
import com.example.domain.model.TlsCertInfo
import com.example.domain.model.WafDetectionInfo
import com.example.domain.model.WebAuditResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Locale
import java.util.concurrent.TimeUnit

class WebSecurityScanner {

    private val client: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .writeTimeout(10, TimeUnit.SECONDS)
        .followRedirects(false)
        .followSslRedirects(false)
        .build()

    private val passiveClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(5, TimeUnit.SECONDS)
        .readTimeout(6, TimeUnit.SECONDS)
        .followRedirects(true)
        .build()

    suspend fun auditTarget(
        rawInput: String,
        onTelemetry: (String) -> Unit = {}
    ): Result<WebAuditResult> = withContext(Dispatchers.IO) {
        runCatching {
            val normalizedUrl = normalizeUrl(rawInput)
            val parsedUrl = normalizedUrl.toHttpUrlOrNull()
                ?: throw IllegalArgumentException("Format URL atau domain tidak valid: $rawInput")

            onTelemetry("[PTES_INIT] Target tervalidasi: ${parsedUrl.host} (${parsedUrl.scheme.uppercase(Locale.US)})")
            val redirectChain = mutableListOf<RedirectHop>()
            var currentUrl = parsedUrl.toString()
            var finalResponse: Response? = null
            val startNanos = System.nanoTime()

            for (hop in 0 until 6) {
                onTelemetry("[HTTP_TRACE] Mengirim probe GET hop #${hop + 1} -> $currentUrl")
                val request = Request.Builder()
                    .url(currentUrl)
                    .header("User-Agent", "QwerSec-Authorized-Auditor/2.0 (+https://qwer.dev/security)")
                    .header("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8")
                    .get()
                    .build()

                val response = client.newCall(request).execute()
                if (response.isRedirect) {
                    val location = response.header("Location")
                    onTelemetry("[HTTP_REDIR] HTTP ${response.code} -> ${location ?: "-"}")
                    redirectChain += RedirectHop(
                        url = currentUrl,
                        statusCode = response.code,
                        location = location
                    )
                    val resolvedNext = location?.let { response.request.url.resolve(it)?.toString() }
                    response.close()
                    if (resolvedNext == null) {
                        throw IllegalStateException("Redirect ke lokasi tidak valid dari $currentUrl")
                    }
                    currentUrl = resolvedNext
                } else {
                    finalResponse = response
                    break
                }
            }

            val response = finalResponse
                ?: throw IllegalStateException("Terlalu banyak pengalihan (redirect loop > 5 hop)")

            response.use { resp ->
                val latencyMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
                val finalHttpUrl = resp.request.url
                onTelemetry("[HTTP_RESP] Status ${resp.code} (${resp.protocol.toString().uppercase(Locale.US)}) dalam ${latencyMs}ms")

                val headersMap = linkedMapOf<String, String>()
                for (i in 0 until resp.headers.size) {
                    val name = resp.headers.name(i)
                    val value = resp.headers.value(i)
                    headersMap[name] = if (headersMap.containsKey(name)) {
                        "${headersMap[name]}; $value"
                    } else {
                        value
                    }
                }

                val bodySnippet = runCatching {
                    resp.peekBody(24 * 1024).string()
                }.getOrDefault("")

                onTelemetry("[TLS_X509] Menginspeksi jabat tangan TLS, cipher suite & sertifikat X.509...")
                val tlsInfo = extractTlsInfo(resp)
                tlsInfo?.let {
                    onTelemetry("[TLS_VERIFIED] ${it.protocol} | ${it.cipherSuite} (${it.daysRemaining}d remaining)")
                }

                onTelemetry("[OWASP_ASVS] Mengaudit HSTS, CSP, XFO, XCTO, COOP & cookie flags...")
                val headerChecks = analyzeHeaders(resp, finalHttpUrl.isHttps)
                val cookieFindings = analyzeCookies(resp.headers("Set-Cookie"))

                onTelemetry("[WAF_STACK] Sidik jari WAF/Edge & teknologi stack...")
                val wafInfo = detectWaf(resp)
                val techStack = detectTechStack(resp, bodySnippet)

                onTelemetry("[CORS_PROBE] Menguji OPTIONS preflight Origin reflection...")
                val corsAudit = auditCors(finalHttpUrl.toString())

                onTelemetry("[PASSIVE_DISC] Memeriksa /.well-known/security.txt & /robots.txt...")
                val disclosureFiles = inspectDisclosureFiles(
                    finalHttpUrl.scheme,
                    finalHttpUrl.host,
                    finalHttpUrl.port
                )

                val serverBanner = resp.header("Server")
                val poweredBy = resp.header("X-Powered-By")

                val scoreMatrix = computeScoreMatrix(
                    isHttps = finalHttpUrl.isHttps,
                    tlsInfo = tlsInfo,
                    headerChecks = headerChecks,
                    corsAudit = corsAudit,
                    wafInfo = wafInfo,
                    serverBanner = serverBanner,
                    poweredBy = poweredBy,
                    cookieFindings = cookieFindings,
                    disclosureFiles = disclosureFiles
                )

                val score = (
                    scoreMatrix.tlsScore * 0.28 +
                        scoreMatrix.headersScore * 0.30 +
                        scoreMatrix.corsScore * 0.16 +
                        scoreMatrix.wafStackScore * 0.12 +
                        scoreMatrix.surfaceScore * 0.14
                    ).toInt().coerceIn(0, 100)

                val grade = scoreToGrade(score)
                val executiveSummary = buildExecutiveSummary(
                    host = finalHttpUrl.host,
                    score = score,
                    grade = grade,
                    headerChecks = headerChecks,
                    corsAudit = corsAudit,
                    tlsInfo = tlsInfo,
                    wafInfo = wafInfo
                )
                onTelemetry("[COMPLETE] Matriks 5-Dimensi selesai: $score/100 (Grade $grade)")

                WebAuditResult(
                    targetUrl = normalizedUrl,
                    finalUrl = finalHttpUrl.toString(),
                    host = finalHttpUrl.host,
                    statusCode = resp.code,
                    protocol = resp.protocol.toString().uppercase(Locale.US),
                    latencyMs = latencyMs,
                    serverBanner = serverBanner,
                    poweredByBanner = poweredBy,
                    score = score,
                    grade = grade,
                    scoreMatrix = scoreMatrix,
                    executiveSummary = executiveSummary,
                    wafInfo = wafInfo,
                    techStack = techStack,
                    corsAudit = corsAudit,
                    tlsInfo = tlsInfo,
                    redirectChain = redirectChain,
                    headerChecks = headerChecks,
                    cookieFindings = cookieFindings,
                    disclosureFiles = disclosureFiles,
                    rawHeaders = headersMap
                )
            }
        }
    }

    suspend fun probeApiEndpoint(
        baseTarget: String,
        endpointPath: String,
        method: String,
        onTelemetry: (String) -> Unit = {}
    ): Result<ApiProbeResult> = withContext(Dispatchers.IO) {
        runCatching {
            val normalizedBase = normalizeUrl(baseTarget)
            val baseHttpUrl = normalizedBase.toHttpUrlOrNull()
                ?: throw IllegalArgumentException("Domain dasar tidak valid: $baseTarget")
            val cleanPath = endpointPath.trim().let {
                if (it.startsWith("/")) it else "/$it"
            }
            val fullUrl = "${baseHttpUrl.scheme}://${baseHttpUrl.host}" +
                (if ((baseHttpUrl.scheme == "https" && baseHttpUrl.port == 443) ||
                    (baseHttpUrl.scheme == "http" && baseHttpUrl.port == 80)
                ) "" else ":${baseHttpUrl.port}") + cleanPath

            val upperMethod = method.uppercase(Locale.US)
            onTelemetry("[API_EXEC] Mengirim $upperMethod -> $fullUrl (Origin untrusted test)")
            val builder = Request.Builder()
                .url(fullUrl)
                .header("User-Agent", "QwerSec-API-Inspector/2.0")
                .header("Accept", "application/json, */*;q=0.8")
                .header("Origin", "https://untrusted-audit.example")

            when (upperMethod) {
                "HEAD" -> builder.head()
                "OPTIONS" -> builder.method("OPTIONS", "".toRequestBody(null))
                else -> builder.get()
            }

            val startNanos = System.nanoTime()
            passiveClient.newCall(builder.build()).execute().use { resp ->
                val latencyMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startNanos)
                val contentType = resp.header("Content-Type")
                val cacheControl = resp.header("Cache-Control")
                val corsAllow = resp.header("Access-Control-Allow-Origin")
                val cspHeader = resp.header("Content-Security-Policy")
                val rateHeaders = listOfNotNull(
                    resp.header("X-RateLimit-Limit")?.let { "Limit=$it" },
                    resp.header("X-RateLimit-Remaining")?.let { "Rem=$it" },
                    resp.header("RateLimit-Limit")?.let { "RateLimit=$it" },
                    resp.header("Retry-After")?.let { "RetryAfter=$it" }
                ).joinToString(" • ").ifBlank { null }

                val preview = runCatching {
                    if (upperMethod == "HEAD") "(HEAD response — tanpa body)"
                    else resp.peekBody(4096).string().take(600).ifBlank { "(Body kosong)" }
                }.getOrDefault("(Tidak dapat membaca body)")

                val findings = mutableListOf<ApiProbeFinding>()
                if (corsAllow == "*" || corsAllow == "https://untrusted-audit.example") {
                    findings += ApiProbeFinding(
                        title = "CORS Terbuka pada Endpoint API",
                        severity = if (resp.header("Access-Control-Allow-Credentials").equals("true", true)) Severity.CRITICAL else Severity.MEDIUM,
                        detail = "Access-Control-Allow-Origin merespons '$corsAllow' terhadap origin pihak ketiga."
                    )
                } else {
                    findings += ApiProbeFinding(
                        title = "Isolasi CORS API Aman",
                        severity = Severity.PASS,
                        detail = "Endpoint tidak memantulkan origin tidak tepercaya."
                    )
                }

                if (cacheControl == null || (!cacheControl.contains("no-store", true) && !cacheControl.contains("private", true))) {
                    findings += ApiProbeFinding(
                        title = "Header Cache-Control API Lemah",
                        severity = Severity.LOW,
                        detail = "Cache-Control (${cacheControl ?: "tidak ada"}) sebaiknya menyertakan 'no-store' untuk data API sensitif."
                    )
                } else {
                    findings += ApiProbeFinding(
                        title = "Kebijakan Cache API Ketat",
                        severity = Severity.PASS,
                        detail = "Cache-Control: $cacheControl"
                    )
                }

                if (rateHeaders == null) {
                    findings += ApiProbeFinding(
                        title = "Header Rate-Limit Tidak Terlihat",
                        severity = Severity.LOW,
                        detail = "Tidak ada header X-RateLimit-* / RateLimit-* yang terekspos pada respons."
                    )
                } else {
                    findings += ApiProbeFinding(
                        title = "Proteksi Rate-Limit Terdeteksi",
                        severity = Severity.PASS,
                        detail = rateHeaders
                    )
                }

                if (resp.header("X-Content-Type-Options")?.equals("nosniff", true) != true) {
                    findings += ApiProbeFinding(
                        title = "X-Content-Type-Options Hilang",
                        severity = Severity.MEDIUM,
                        detail = "Tambahkan 'nosniff' agar respons JSON/API tidak di-sniff sebagai HTML."
                    )
                }

                ApiProbeResult(
                    endpointUrl = fullUrl,
                    method = upperMethod,
                    statusCode = resp.code,
                    latencyMs = latencyMs,
                    contentType = contentType,
                    cacheControl = cacheControl,
                    rateLimitInfo = rateHeaders,
                    corsAllowOrigin = corsAllow,
                    cspHeader = cspHeader,
                    bodyPreview = preview,
                    findings = findings
                )
            }
        }
    }

    private fun detectWaf(response: Response): WafDetectionInfo {
        val evidence = mutableListOf<String>()
        val server = response.header("Server").orEmpty()
        val via = response.header("Via").orEmpty()
        val cookies = response.headers("Set-Cookie").joinToString(";")

        val provider = when {
            response.header("cf-ray") != null || server.contains("cloudflare", true) -> {
                response.header("cf-ray")?.let { evidence += "cf-ray: $it" }
                if (server.contains("cloudflare", true)) evidence += "Server: $server"
                "Cloudflare WAF / CDN"
            }
            response.header("x-amz-cf-id") != null || via.contains("CloudFront", true) || cookies.contains("AWSALB") -> {
                response.header("x-amz-cf-id")?.let { evidence += "x-amz-cf-id" }
                if (via.isNotBlank()) evidence += "Via: $via"
                "AWS CloudFront / AWS WAF"
            }
            response.header("x-sucuri-id") != null || server.contains("Sucuri", true) -> {
                evidence += "x-sucuri-id / Server: Sucuri"
                "Sucuri CloudProxy WAF"
            }
            response.header("x-iinfo") != null || cookies.contains("incap_ses_") || server.contains("Imperva", true) -> {
                evidence += "Imperva cookie / x-iinfo"
                "Imperva Incapsula WAF"
            }
            response.header("x-akamai-transformed") != null || response.header("akamai-grn") != null || server.contains("AkamaiGHost", true) -> {
                evidence += "Akamai edge headers"
                "Akamai Kona / Edge"
            }
            response.header("x-fastly-request-id") != null || response.header("fastly-debug-digest") != null -> {
                evidence += "x-fastly-request-id"
                "Fastly Next-Gen WAF / CDN"
            }
            response.header("x-vercel-id") != null || server.contains("Vercel", true) -> {
                evidence += "x-vercel-id"
                "Vercel Edge Firewall"
            }
            server.equals("gws", true) || server.contains("Google Frontend", true) || via.contains("google", true) -> {
                evidence += "Server: $server"
                "Google Cloud Armor / GFE"
            }
            else -> ""
        }

        return if (provider.isNotEmpty()) {
            WafDetectionInfo(
                detected = true,
                providerName = provider,
                confidence = if (evidence.size >= 2) "Tinggi" else "Sedang",
                evidenceHeaders = evidence
            )
        } else {
            WafDetectionInfo(
                detected = false,
                providerName = "Tidak Terdeteksi (Origin Langsung / Custom)",
                confidence = "N/A",
                evidenceHeaders = emptyList()
            )
        }
    }

    private fun detectTechStack(response: Response, bodySnippet: String): List<TechStackItem> {
        val items = mutableListOf<TechStackItem>()
        val server = response.header("Server")
        val poweredBy = response.header("X-Powered-By")
        val cookies = response.headers("Set-Cookie").joinToString(";")

        if (!server.isNullOrBlank()) {
            items += TechStackItem(name = server, category = "Web Server / Edge", evidence = "Header Server")
        }
        if (!poweredBy.isNullOrBlank()) {
            items += TechStackItem(name = poweredBy, category = "Runtime / Backend", evidence = "Header X-Powered-By")
        }
        if (response.header("x-nextjs-cache") != null || bodySnippet.contains("/_next/static")) {
            items += TechStackItem(name = "Next.js", category = "Frontend Framework", evidence = "Path /_next/static atau x-nextjs-cache")
        }
        if (bodySnippet.contains("wp-content/", true) || bodySnippet.contains("wp-includes/", true)) {
            items += TechStackItem(name = "WordPress", category = "CMS", evidence = "Path /wp-content")
        }
        if (cookies.contains("laravel_session", true) || cookies.contains("XSRF-TOKEN", true)) {
            items += TechStackItem(name = "Laravel (PHP)", category = "Backend Framework", evidence = "Cookie laravel_session / XSRF-TOKEN")
        }
        if (cookies.contains("JSESSIONID", true)) {
            items += TechStackItem(name = "Java / Spring / Servlet", category = "Backend Runtime", evidence = "Cookie JSESSIONID")
        }
        if (cookies.contains("csrftoken", true) && response.header("X-Frame-Options") != null) {
            items += TechStackItem(name = "Django (Python)", category = "Backend Framework", evidence = "Cookie csrftoken")
        }
        val generatorMatch = Regex("<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE)
            .find(bodySnippet)
        generatorMatch?.groupValues?.getOrNull(1)?.let { gen ->
            items += TechStackItem(name = gen, category = "Generator", evidence = "<meta generator>")
        }

        if (items.isEmpty()) {
            items += TechStackItem(
                name = "Minimal Banner (Hardened)",
                category = "Postur Stack",
                evidence = "Tidak ada sidik jari teknologi eksplisit"
            )
        }
        return items.distinctBy { it.name }
    }

    private fun auditCors(targetUrl: String): CorsAuditInfo {
        val testedOrigin = "https://untrusted-audit.example"
        return runCatching {
            val req = Request.Builder()
                .url(targetUrl)
                .header("Origin", testedOrigin)
                .header("Access-Control-Request-Method", "POST")
                .header("User-Agent", "QwerSec-CORS-Auditor/2.0")
                .method("OPTIONS", "".toRequestBody(null))
                .build()

            passiveClient.newCall(req).execute().use { resp ->
                val allowOrigin = resp.header("Access-Control-Allow-Origin")
                val allowCreds = resp.header("Access-Control-Allow-Credentials").equals("true", ignoreCase = true)
                val allowMethods = resp.header("Access-Control-Allow-Methods")
                val reflectsUntrusted = allowOrigin.equals(testedOrigin, ignoreCase = true)
                val wildcardWithCreds = allowOrigin == "*" && allowCreds

                when {
                    reflectsUntrusted && allowCreds -> CorsAuditInfo(
                        testedOrigin = testedOrigin,
                        allowOriginHeader = allowOrigin,
                        allowCredentials = true,
                        allowMethods = allowMethods,
                        reflectsUntrustedOrigin = true,
                        isWildcardWithCredentials = false,
                        severity = Severity.CRITICAL,
                        summary = "Bahaya Kritis: Server memantulkan Origin acak bersamaan dengan Access-Control-Allow-Credentials: true.",
                        remediation = "Validasi header Origin terhadap whitelist domain tepercaya secara ketat; jangan pernah memantulkan Origin mentah."
                    )
                    reflectsUntrusted -> CorsAuditInfo(
                        testedOrigin = testedOrigin,
                        allowOriginHeader = allowOrigin,
                        allowCredentials = false,
                        allowMethods = allowMethods,
                        reflectsUntrustedOrigin = true,
                        isWildcardWithCredentials = false,
                        severity = Severity.HIGH,
                        summary = "Server memantulkan Origin pihak ketiga ($testedOrigin) pada header Access-Control-Allow-Origin.",
                        remediation = "Batasi Access-Control-Allow-Origin hanya ke domain resmi yang diizinkan."
                    )
                    wildcardWithCreds -> CorsAuditInfo(
                        testedOrigin = testedOrigin,
                        allowOriginHeader = allowOrigin,
                        allowCredentials = true,
                        allowMethods = allowMethods,
                        reflectsUntrustedOrigin = false,
                        isWildcardWithCredentials = true,
                        severity = Severity.HIGH,
                        summary = "Konfigurasi berbahaya: Wildcard (*) dipasangkan dengan Allow-Credentials: true.",
                        remediation = "Hapus wildcard (*) jika endpoint menggunakan cookie/kredensial."
                    )
                    allowOrigin == "*" -> CorsAuditInfo(
                        testedOrigin = testedOrigin,
                        allowOriginHeader = "*",
                        allowCredentials = false,
                        allowMethods = allowMethods,
                        reflectsUntrustedOrigin = false,
                        isWildcardWithCredentials = false,
                        severity = Severity.LOW,
                        summary = "CORS publik (Access-Control-Allow-Origin: *) tanpa kredensial. Aman hanya untuk aset/API publik.",
                        remediation = "Pastikan tidak ada endpoint privat/autentikasi yang mewarisi kebijakan '*'."
                    )
                    else -> CorsAuditInfo(
                        testedOrigin = testedOrigin,
                        allowOriginHeader = allowOrigin,
                        allowCredentials = allowCreds,
                        allowMethods = allowMethods,
                        reflectsUntrustedOrigin = false,
                        isWildcardWithCredentials = false,
                        severity = Severity.PASS,
                        summary = "Kebijakan CORS menolak atau mengisolasi origin asing dengan baik.",
                        remediation = "Pertahankan kebijakan whitelist Origin yang ketat."
                    )
                }
            }
        }.getOrElse {
            CorsAuditInfo(
                testedOrigin = testedOrigin,
                allowOriginHeader = null,
                allowCredentials = false,
                allowMethods = null,
                reflectsUntrustedOrigin = false,
                isWildcardWithCredentials = false,
                severity = Severity.PASS,
                summary = "Preflight OPTIONS tidak mengekspos akses lintas-origin ke penguji eksternal.",
                remediation = "Pastikan aturan CORS tetap diverifikasi pada endpoint API terautentikasi."
            )
        }
    }

    private fun computeScoreMatrix(
        isHttps: Boolean,
        tlsInfo: TlsCertInfo?,
        headerChecks: List<HeaderCheckResult>,
        corsAudit: CorsAuditInfo,
        wafInfo: WafDetectionInfo,
        serverBanner: String?,
        poweredBy: String?,
        cookieFindings: List<CookieSecurityInfo>,
        disclosureFiles: DisclosureFilesInfo
    ): ScoreMatrix {
        var tlsScore = if (isHttps) 100 else 15
        if (tlsInfo != null) {
            if (!tlsInfo.isStrongTls) tlsScore -= 25
            if (tlsInfo.daysRemaining < 0) tlsScore -= 60
            else if (tlsInfo.daysRemaining <= 14) tlsScore -= 15
        }

        var headersScore = 100
        headerChecks.forEach { check ->
            headersScore -= when (check.severity) {
                Severity.CRITICAL -> 28
                Severity.HIGH -> 20
                Severity.MEDIUM -> 12
                Severity.LOW -> 6
                Severity.PASS -> 0
            }
        }

        val corsScore = when (corsAudit.severity) {
            Severity.CRITICAL -> 15
            Severity.HIGH -> 45
            Severity.MEDIUM -> 70
            Severity.LOW -> 88
            Severity.PASS -> 100
        }

        var wafStackScore = if (wafInfo.detected) 95 else 70
        if (poweredBy != null) wafStackScore -= 15
        if (serverBanner?.contains(Regex("\\d+\\.\\d+")) == true) wafStackScore -= 10

        var surfaceScore = 100
        cookieFindings.forEach { c ->
            if (!c.hasSecure) surfaceScore -= 18
            if (!c.hasHttpOnly) surfaceScore -= 15
            if (c.sameSite == null) surfaceScore -= 8
        }
        if (disclosureFiles.hasSecurityTxt) surfaceScore = (surfaceScore + 5).coerceAtMost(100)
        else surfaceScore -= 8

        return ScoreMatrix(
            tlsScore = tlsScore.coerceIn(0, 100),
            headersScore = headersScore.coerceIn(0, 100),
            corsScore = corsScore.coerceIn(0, 100),
            wafStackScore = wafStackScore.coerceIn(0, 100),
            surfaceScore = surfaceScore.coerceIn(0, 100)
        )
    }

    private fun buildExecutiveSummary(
        host: String,
        score: Int,
        grade: String,
        headerChecks: List<HeaderCheckResult>,
        corsAudit: CorsAuditInfo,
        tlsInfo: TlsCertInfo?,
        wafInfo: WafDetectionInfo
    ): ExecutiveSummary {
        val allSeverities = headerChecks.map { it.severity } + corsAudit.severity
        val critical = allSeverities.count { it == Severity.CRITICAL }
        val high = allSeverities.count { it == Severity.HIGH }
        val medium = allSeverities.count { it == Severity.MEDIUM }

        val riskRating = when {
            critical > 0 || score < 50 -> "RISIKO TINGGI (KRITIS)"
            high > 0 || score < 75 -> "RISIKO MENENGAH"
            score < 90 -> "RISIKO RENDAH"
            else -> "POSTUR OPTIMAL"
        }

        val remediations = mutableListOf<String>()
        if (corsAudit.severity == Severity.CRITICAL || corsAudit.severity == Severity.HIGH) {
            remediations += corsAudit.remediation
        }
        headerChecks
            .filter { it.severity != Severity.PASS }
            .sortedByDescending { it.severity.weight }
            .take(3)
            .forEach { remediations += "${it.headerName}: ${it.remediation}" }

        if (remediations.isEmpty()) {
            remediations += "Pertahankan rotasi sertifikat TLS otomatis dan audit berkala setiap rilis fitur baru."
        }

        val tlsDesc = tlsInfo?.let { "${it.protocol} (${it.daysRemaining} hari tersisa)" } ?: "Tanpa TLS (HTTP)"
        val wafDesc = if (wafInfo.detected) "dilindungi ${wafInfo.providerName}" else "tanpa WAF edge terdeteksi"
        val paragraph = "Audit berizin terhadap $host memperoleh skor $score/100 (Grade $grade) dengan klasifikasi $riskRating. " +
            "Transport berjalan pada $tlsDesc dan $wafDesc. Ditemukan $critical temuan kritis, $high tinggi, dan $medium sedang."

        return ExecutiveSummary(
            riskRating = riskRating,
            criticalCount = critical,
            highCount = high,
            mediumCount = medium,
            topRemediations = remediations.take(3),
            summaryParagraph = paragraph
        )
    }

    private fun normalizeUrl(raw: String): String {
        val trimmed = raw.trim()
        require(trimmed.isNotEmpty()) { "Masukkan domain atau URL target terlebih dahulu." }
        return if (trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true)
        ) {
            trimmed
        } else {
            "https://$trimmed"
        }
    }

    private fun extractTlsInfo(response: Response): TlsCertInfo? {
        val handshake = response.handshake ?: return null
        val cert = handshake.peerCertificates.firstOrNull() as? X509Certificate ?: return null

        val dateFormat = SimpleDateFormat("dd MMM yyyy", Locale.US)
        val now = System.currentTimeMillis()
        val daysRemaining = TimeUnit.MILLISECONDS.toDays(cert.notAfter.time - now)

        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        val fingerprint = digest.joinToString(":") { "%02X".format(it) }

        val sans = runCatching {
            cert.subjectAlternativeNames
                ?.mapNotNull { entry -> entry.getOrNull(1)?.toString() }
                ?.distinct()
                ?: emptyList()
        }.getOrDefault(emptyList())

        val protocolName = handshake.tlsVersion.javaName
        val cipherName = handshake.cipherSuite.javaName
        val warnings = mutableListOf<String>()

        if (protocolName.contains("1.0") || protocolName.contains("1.1")) {
            warnings += "Protokol usang ($protocolName) rentan terhadap serangan downgrade."
        }
        if (daysRemaining < 0) {
            warnings += "Sertifikat TLS sudah kedaluwarsa!"
        } else if (daysRemaining <= 14) {
            warnings += "Sertifikat akan kedaluwarsa dalam $daysRemaining hari."
        }
        if (cipherName.contains("RC4", true) || cipherName.contains("3DES", true) || cipherName.contains("CBC", true)) {
            warnings += "Cipher suite ($cipherName) kurang optimal dibanding AEAD/GCM/ChaCha20."
        }

        return TlsCertInfo(
            protocol = protocolName,
            cipherSuite = cipherName,
            subject = cert.subjectX500Principal.name,
            issuer = cert.issuerX500Principal.name,
            validFrom = dateFormat.format(cert.notBefore),
            validUntil = dateFormat.format(cert.notAfter),
            daysRemaining = daysRemaining,
            sha256Fingerprint = fingerprint,
            subjectAltNames = sans,
            isStrongTls = (protocolName.contains("1.3") || protocolName.contains("1.2")) && warnings.isEmpty(),
            tlsWarnings = warnings
        )
    }

    private fun analyzeHeaders(response: Response, isHttps: Boolean): List<HeaderCheckResult> {
        val results = mutableListOf<HeaderCheckResult>()

        val hsts = response.header("Strict-Transport-Security")
        val hstsMaxAge = hsts?.let {
            Regex("max-age=(\\d+)", RegexOption.IGNORE_CASE).find(it)?.groupValues?.getOrNull(1)?.toLongOrNull()
        }
        results += when {
            !isHttps -> HeaderCheckResult(
                headerName = "Strict-Transport-Security",
                present = false,
                value = null,
                severity = Severity.CRITICAL,
                summary = "Target diakses lewat HTTP tanpa enkripsi TLS.",
                remediation = "Aktifkan HTTPS penuh dan tambahkan Strict-Transport-Security: max-age=31536000; includeSubDomains; preload."
            )
            hsts == null -> HeaderCheckResult(
                headerName = "Strict-Transport-Security",
                present = false,
                value = null,
                severity = Severity.HIGH,
                summary = "HSTS tidak ditemukan; rentan terhadap SSL stripping pada kunjungan pertama.",
                remediation = "Tambahkan header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload"
            )
            (hstsMaxAge ?: 0L) < 15552000L -> HeaderCheckResult(
                headerName = "Strict-Transport-Security",
                present = true,
                value = hsts,
                severity = Severity.MEDIUM,
                summary = "Durasi HSTS max-age kurang dari 6 bulan (${hstsMaxAge ?: 0} detik).",
                remediation = "Tingkatkan max-age minimal menjadi 31536000 (1 tahun)."
            )
            else -> HeaderCheckResult(
                headerName = "Strict-Transport-Security",
                present = true,
                value = hsts,
                severity = Severity.PASS,
                summary = "HSTS aktif dengan durasi perlindungan kuat.",
                remediation = "Pertahankan konfigurasi HSTS dan pertimbangkan direktif preload."
            )
        }

        val csp = response.header("Content-Security-Policy")
        val hasUnsafeInline = csp?.contains("'unsafe-inline'", ignoreCase = true) == true
        val hasUnsafeEval = csp?.contains("'unsafe-eval'", ignoreCase = true) == true
        results += when {
            csp == null -> HeaderCheckResult(
                headerName = "Content-Security-Policy",
                present = false,
                value = null,
                severity = Severity.HIGH,
                summary = "CSP tidak ada; mitigasi terhadap serangan XSS & injection terbatas.",
                remediation = "Terapkan CSP ketat dengan nonce/hash dan default-src 'self'; object-src 'none'."
            )
            hasUnsafeInline || hasUnsafeEval -> HeaderCheckResult(
                headerName = "Content-Security-Policy",
                present = true,
                value = csp,
                severity = Severity.MEDIUM,
                summary = "CSP ditemukan tetapi mengandung 'unsafe-inline' atau 'unsafe-eval'.",
                remediation = "Ganti 'unsafe-inline'/'unsafe-eval' dengan cryptographic nonce atau strict-dynamic."
            )
            else -> HeaderCheckResult(
                headerName = "Content-Security-Policy",
                present = true,
                value = csp,
                severity = Severity.PASS,
                summary = "CSP aktif tanpa direktif unsafe-inline/unsafe-eval.",
                remediation = "Lakukan audit berkala pada whitelist domain sumber skrip."
            )
        }

        val xfo = response.header("X-Frame-Options")
        val hasFrameAncestors = csp?.contains("frame-ancestors", ignoreCase = true) == true
        results += if (xfo != null || hasFrameAncestors) {
            HeaderCheckResult(
                headerName = "X-Frame-Options / Frame-Ancestors",
                present = true,
                value = xfo ?: "CSP frame-ancestors",
                severity = Severity.PASS,
                summary = "Perlindungan anti-Clickjacking aktif.",
                remediation = "Konfigurasi sudah memadai."
            )
        } else {
            HeaderCheckResult(
                headerName = "X-Frame-Options",
                present = false,
                value = null,
                severity = Severity.MEDIUM,
                summary = "Rentan disematkan dalam iframe pihak ketiga (Clickjacking).",
                remediation = "Set X-Frame-Options: DENY atau CSP frame-ancestors 'none'."
            )
        }

        val xcto = response.header("X-Content-Type-Options")
        results += if (xcto.equals("nosniff", ignoreCase = true)) {
            HeaderCheckResult(
                headerName = "X-Content-Type-Options",
                present = true,
                value = xcto,
                severity = Severity.PASS,
                summary = "MIME-type sniffing diblokir (nosniff).",
                remediation = "Konfigurasi sudah sesuai standar OWASP."
            )
        } else {
            HeaderCheckResult(
                headerName = "X-Content-Type-Options",
                present = xcto != null,
                value = xcto,
                severity = Severity.MEDIUM,
                summary = "Browser dapat menebak MIME-type file secara tidak aman.",
                remediation = "Tambahkan header: X-Content-Type-Options: nosniff"
            )
        }

        val refPolicy = response.header("Referrer-Policy")
        results += if (refPolicy != null) {
            HeaderCheckResult(
                headerName = "Referrer-Policy",
                present = true,
                value = refPolicy,
                severity = Severity.PASS,
                summary = "Kebijakan kebocoran URL referrer terkontrol.",
                remediation = "Pastikan menggunakan strict-origin-when-cross-origin atau no-referrer."
            )
        } else {
            HeaderCheckResult(
                headerName = "Referrer-Policy",
                present = false,
                value = null,
                severity = Severity.LOW,
                summary = "Referrer-Policy belum didefinisikan.",
                remediation = "Tambahkan Referrer-Policy: strict-origin-when-cross-origin"
            )
        }

        val permPolicy = response.header("Permissions-Policy")
        results += if (permPolicy != null) {
            HeaderCheckResult(
                headerName = "Permissions-Policy",
                present = true,
                value = permPolicy,
                severity = Severity.PASS,
                summary = "Akses API browser sensitif (kamera, mikrofon, lokasi) dibatasi.",
                remediation = "Pertahankan kebijakan least-privilege."
            )
        } else {
            HeaderCheckResult(
                headerName = "Permissions-Policy",
                present = false,
                value = null,
                severity = Severity.LOW,
                summary = "Permissions-Policy tidak diset.",
                remediation = "Tambahkan Permissions-Policy: geolocation=(), camera=(), microphone=()"
            )
        }

        val coop = response.header("Cross-Origin-Opener-Policy")
        results += if (coop != null) {
            HeaderCheckResult(
                headerName = "Cross-Origin-Opener-Policy",
                present = true,
                value = coop,
                severity = Severity.PASS,
                summary = "Isolasi browsing context lintas origin aktif ($coop).",
                remediation = "Sudah memenuhi standar isolasi Spectre/XS-Leaks."
            )
        } else {
            HeaderCheckResult(
                headerName = "Cross-Origin-Opener-Policy",
                present = false,
                value = null,
                severity = Severity.LOW,
                summary = "COOP belum dikonfigurasi untuk isolasi tab lintas origin.",
                remediation = "Pertimbangkan Cross-Origin-Opener-Policy: same-origin"
            )
        }

        val server = response.header("Server")
        val powered = response.header("X-Powered-By")
        val leaksVersion = (server?.contains(Regex("\\d+\\.\\d+")) == true) || powered != null
        results += if (leaksVersion) {
            HeaderCheckResult(
                headerName = "Fingerprinting Server / X-Powered-By",
                present = true,
                value = listOfNotNull(server?.let { "Server: $it" }, powered?.let { "X-Powered-By: $it" }).joinToString(" | "),
                severity = Severity.LOW,
                summary = "Header mengekspos versi teknologi/server ke penyerang.",
                remediation = "Sembunyikan versi pada header Server dan hapus header X-Powered-By."
            )
        } else {
            HeaderCheckResult(
                headerName = "Fingerprinting Server / X-Powered-By",
                present = true,
                value = server ?: "Tersembunyi",
                severity = Severity.PASS,
                summary = "Tidak ada kebocoran versi framework pada header respons.",
                remediation = "Kebersihan banner server terjaga."
            )
        }

        return results
    }

    private fun analyzeCookies(cookies: List<String>): List<CookieSecurityInfo> {
        return cookies.map { raw ->
            val parts = raw.split(";").map { it.trim() }
            val name = parts.firstOrNull()?.substringBefore("=") ?: "unknown"
            val attrs = parts.drop(1)
            val hasSecure = attrs.any { it.equals("Secure", ignoreCase = true) }
            val hasHttpOnly = attrs.any { it.equals("HttpOnly", ignoreCase = true) }
            val sameSite = attrs.firstOrNull { it.startsWith("SameSite=", ignoreCase = true) }
                ?.substringAfter("=")
            CookieSecurityInfo(
                name = name,
                hasSecure = hasSecure,
                hasHttpOnly = hasHttpOnly,
                sameSite = sameSite,
                isCompliant = hasSecure && hasHttpOnly && sameSite != null
            )
        }
    }

    private fun inspectDisclosureFiles(scheme: String, host: String, port: Int): DisclosureFilesInfo {
        val portPart = if ((scheme == "https" && port == 443) || (scheme == "http" && port == 80)) "" else ":$port"
        val origin = "$scheme://$host$portPart"

        var hasSecTxt = false
        var secTxtPreview: String? = null
        runCatching {
            val req = Request.Builder().url("$origin/.well-known/security.txt").get().build()
            passiveClient.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val body = resp.body?.string().orEmpty()
                    if (body.contains("Contact:", ignoreCase = true) || body.contains("Expires:", ignoreCase = true)) {
                        hasSecTxt = true
                        secTxtPreview = body.lines().take(6).joinToString("\n")
                    }
                }
            }
        }

        var hasRobots = false
        var disallowCount = 0
        val interestingPaths = mutableListOf<String>()
        runCatching {
            val req = Request.Builder().url("$origin/robots.txt").get().build()
            passiveClient.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    val body = resp.body?.string().orEmpty()
                    if (body.contains("User-agent", ignoreCase = true) || body.contains("Disallow", ignoreCase = true)) {
                        hasRobots = true
                        body.lines().forEach { line ->
                            val trimmed = line.trim()
                            if (trimmed.startsWith("Disallow:", ignoreCase = true)) {
                                disallowCount++
                                val path = trimmed.substringAfter(":").trim()
                                if (path.isNotEmpty() && interestingPaths.size < 6) {
                                    interestingPaths += path
                                }
                            }
                        }
                    }
                }
            }
        }

        return DisclosureFilesInfo(
            hasSecurityTxt = hasSecTxt,
            securityTxtPreview = secTxtPreview,
            hasRobotsTxt = hasRobots,
            robotsDisallowCount = disallowCount,
            robotsInterestingPaths = interestingPaths
        )
    }

    private fun scoreToGrade(score: Int): String = when {
        score >= 95 -> "A+"
        score >= 85 -> "A"
        score >= 75 -> "B"
        score >= 60 -> "C"
        score >= 45 -> "D"
        else -> "F"
    }
}
