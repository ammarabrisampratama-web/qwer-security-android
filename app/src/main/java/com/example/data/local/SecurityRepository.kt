package com.example.data.local

import com.example.data.academy.CyberAcademyEngine
import com.example.data.crypto.CryptoSecurityLab
import com.example.data.network.NetworkReconScanner
import com.example.data.network.WebSecurityScanner
import com.example.domain.model.ApiProbeResult
import com.example.domain.model.CtSubdomainResult
import com.example.domain.model.CtfMission
import com.example.domain.model.CyberTerm
import com.example.domain.model.DnsReconResult
import com.example.domain.model.EducationLevel
import com.example.domain.model.EducationModule
import com.example.domain.model.HashOutput
import com.example.domain.model.JwtAuditResult
import com.example.domain.model.PasswordAuditResult
import com.example.domain.model.PhishingAnalysisResult
import com.example.domain.model.PortScanResult
import com.example.domain.model.RdapDomainInfo
import com.example.domain.model.Severity
import com.example.domain.model.WebAuditResult
import kotlinx.coroutines.flow.Flow
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class SecurityRepository(
    private val webScanner: WebSecurityScanner,
    private val reconScanner: NetworkReconScanner,
    private val cryptoLab: CryptoSecurityLab,
    private val academyEngine: CyberAcademyEngine,
    private val auditReportDao: AuditReportDao,
    private val authPrefs: AuthorizationPreferences
) {
    val savedReports: Flow<List<AuditReportEntity>> = auditReportDao.observeAllReports()
    val isRoeConfirmed: Flow<Boolean> = authPrefs.isRoeConfirmed
    val lastTarget: Flow<String> = authPrefs.lastTarget
    val customTargets: Flow<List<String>> = authPrefs.customTargets
    val solvedCtfIds: Flow<Set<String>> = authPrefs.solvedCtfIds
    val checkedHygieneIds: Flow<Set<String>> = authPrefs.checkedHygieneIds

    suspend fun confirmRoe(confirmed: Boolean) = authPrefs.setRoeConfirmed(confirmed)
    suspend fun addCustomTarget(target: String) = authPrefs.addCustomTarget(target)
    suspend fun removeCustomTarget(target: String) = authPrefs.removeCustomTarget(target)
    suspend fun markCtfSolved(id: String) = authPrefs.markCtfSolved(id)
    suspend fun toggleHygieneItem(id: String) = authPrefs.toggleHygieneItem(id)

    suspend fun runWebAudit(
        urlOrHost: String,
        onTelemetry: (String) -> Unit = {}
    ): Result<WebAuditResult> {
        authPrefs.setLastTarget(urlOrHost.trim())
        return webScanner.auditTarget(urlOrHost, onTelemetry)
    }

    suspend fun probeApiEndpoint(
        baseTarget: String,
        path: String,
        method: String,
        onTelemetry: (String) -> Unit = {}
    ): Result<ApiProbeResult> {
        return webScanner.probeApiEndpoint(baseTarget, path, method, onTelemetry)
    }

    suspend fun runDnsRecon(
        domainOrUrl: String,
        onTelemetry: (String) -> Unit = {}
    ): Result<DnsReconResult> = reconScanner.resolveDnsAndAudit(domainOrUrl, onTelemetry)

    suspend fun discoverCtSubdomains(
        domainOrUrl: String,
        onTelemetry: (String) -> Unit = {}
    ): Result<CtSubdomainResult> = reconScanner.discoverCtSubdomains(domainOrUrl, onTelemetry)

    suspend fun lookupRdapDomain(domainOrUrl: String): Result<RdapDomainInfo> =
        reconScanner.lookupRdapDomain(domainOrUrl)

    suspend fun runPortProbe(domainOrUrl: String): Result<List<PortScanResult>> =
        reconScanner.probeAuthorizedPorts(domainOrUrl)

    fun auditJwt(token: String): JwtAuditResult = cryptoLab.auditJwt(token)

    fun computeHashes(input: String, hmacSecret: String): HashOutput =
        cryptoLab.computeHashes(input, hmacSecret)

    fun auditPassword(password: String): PasswordAuditResult = cryptoLab.auditPassword(password)

    fun generateSecureToken(length: Int = 24): String = cryptoLab.generateSecureToken(length)

    fun encodeBase64(input: String): String = cryptoLab.encodeBase64(input)
    fun decodeBase64(input: String): String = cryptoLab.decodeBase64(input)
    fun encodeUrl(input: String): String = cryptoLab.encodeUrl(input)
    fun decodeUrl(input: String): String = cryptoLab.decodeUrl(input)
    fun encodeHex(input: String): String = cryptoLab.encodeHex(input)
    fun decodeHex(input: String): String = cryptoLab.decodeHex(input)
    fun rot13(input: String): String = cryptoLab.rot13(input)

    fun analyzePhishingUrl(url: String): PhishingAnalysisResult = academyEngine.analyzePhishingUrl(url)
    fun getCtfMissions(): List<CtfMission> = academyEngine.getCtfMissions()
    fun getGlossaryTerms(): List<CyberTerm> = academyEngine.getGlossaryTerms()
    fun getHygieneChecklist(): List<Pair<String, String>> = academyEngine.getHygieneChecklist()
    fun getEducationModule(level: EducationLevel): EducationModule = academyEngine.getEducationModule(level)
    fun rankForXp(xp: Int): String = academyEngine.rankForXp(xp)

    suspend fun saveWebAuditToVault(result: WebAuditResult) {
        val issuesCount = result.headerChecks.count { it.severity != Severity.PASS }
        val markdown = formatWebAuditMarkdown(result)
        val entity = AuditReportEntity(
            targetHost = result.host,
            targetUrl = result.finalUrl,
            scanType = "WEB_AUDIT",
            score = result.score,
            grade = result.grade,
            tlsProtocol = result.tlsInfo?.protocol ?: "HTTP (No TLS)",
            summary = "${result.executiveSummary.riskRating} • ${result.wafInfo.providerName.substringBefore(" ")} • $issuesCount temuan",
            detailedMarkdown = markdown,
            timestampMillis = result.timestampMillis
        )
        auditReportDao.insertReport(entity)
    }

    suspend fun saveDnsReconToVault(
        recon: DnsReconResult,
        ports: List<PortScanResult>,
        ctResult: CtSubdomainResult?,
        rdapInfo: RdapDomainInfo?
    ) {
        val openPorts = ports.filter { it.isOpen }
        var score = 100
        if (!recon.emailAudit.hasSpf) score -= 20
        if (!recon.emailAudit.hasDmarc) score -= 20
        if (!recon.emailAudit.hasCaa) score -= 10
        if (rdapInfo != null && !rdapInfo.dnssecSigned) score -= 5
        openPorts.forEach { port ->
            score -= when (port.severity) {
                Severity.CRITICAL -> 25
                Severity.HIGH -> 15
                Severity.MEDIUM -> 8
                else -> 0
            }
        }
        val clamped = score.coerceIn(0, 100)
        val grade = when {
            clamped >= 90 -> "A"
            clamped >= 75 -> "B"
            clamped >= 60 -> "C"
            else -> "D"
        }

        val markdown = buildString {
            appendLine("# Ringkasan Eksekutif Recon QWER")
            appendLine("Domain: ${recon.domain}")
            appendLine("Waktu: ${SimpleDateFormat("dd MMM yyyy HH:mm", Locale.US).format(Date(recon.timestampMillis))}")
            appendLine("Skor Infrastruktur: $clamped/100 ($grade)")
            appendLine()
            appendLine("## Audit DNS & Email")
            appendLine("- SPF: ${if (recon.emailAudit.hasSpf) recon.emailAudit.spfRecord else "TIDAK ADA"}")
            appendLine("- DMARC: ${if (recon.emailAudit.hasDmarc) recon.emailAudit.dmarcRecord else "TIDAK ADA"}")
            appendLine("- CAA: ${if (recon.emailAudit.hasCaa) recon.emailAudit.caaRecords.joinToString() else "TIDAK ADA"}")
            rdapInfo?.let { rdap ->
                appendLine()
                appendLine("## Kepemilikan RDAP")
                appendLine("- Registrar: ${rdap.registrar}")
                appendLine("- Kedaluwarsa: ${rdap.expiresDate ?: "-"}")
                appendLine("- DNSSEC: ${if (rdap.dnssecSigned) "Aktif" else "Tidak Aktif"}")
            }
            ctResult?.let { ct ->
                appendLine()
                appendLine("## Subdomain CT-Log (${ct.subdomains.size} unik)")
                ct.subdomains.take(15).forEach { sub ->
                    appendLine("- ${sub.hostname} (${sub.issuerCount} sertifikat)")
                }
            }
            if (ports.isNotEmpty()) {
                appendLine()
                appendLine("## Port Terbuka (${openPorts.size}/${ports.size})")
                openPorts.forEach { p ->
                    appendLine("- Port ${p.port}/${p.serviceName} (${p.latencyMs}ms) [${p.severity.label}]: ${p.riskNote}")
                }
            }
        }

        auditReportDao.insertReport(
            AuditReportEntity(
                targetHost = recon.domain,
                targetUrl = "dns://${recon.domain}",
                scanType = "DNS_RECON",
                score = clamped,
                grade = grade,
                tlsProtocol = if (rdapInfo?.dnssecSigned == true) "DNSSEC Signed" else if (recon.emailAudit.hasCaa) "CAA Locked" else "Standard DNS",
                summary = "${recon.records.size} DNS • ${ctResult?.subdomains?.size ?: 0} subdomain • ${openPorts.size} port terbuka",
                detailedMarkdown = markdown,
                timestampMillis = recon.timestampMillis
            )
        )
    }

    suspend fun deleteReport(id: Long) = auditReportDao.deleteReportById(id)

    suspend fun clearVault() = auditReportDao.clearAll()

    fun formatWebAuditMarkdown(result: WebAuditResult): String = buildString {
        val dateStr = SimpleDateFormat("dd MMM yyyy HH:mm:ss", Locale.US).format(Date(result.timestampMillis))
        appendLine("# Ringkasan Eksekutif Audit Keamanan QWER")
        appendLine("Target: ${result.finalUrl}")
        appendLine("Waktu: $dateStr")
        appendLine("Peringkat Risiko: ${result.executiveSummary.riskRating}")
        appendLine("Skor Total: ${result.score}/100 (Grade ${result.grade})")
        appendLine()
        appendLine("## Ringkasan Manajemen")
        appendLine(result.executiveSummary.summaryParagraph)
        appendLine()
        appendLine("## Matriks Skor 5-Dimensi")
        appendLine("- TLS Transport: ${result.scoreMatrix.tlsScore}/100")
        appendLine("- Header OWASP: ${result.scoreMatrix.headersScore}/100")
        appendLine("- Keamanan CORS: ${result.scoreMatrix.corsScore}/100")
        appendLine("- WAF & Stack: ${result.scoreMatrix.wafStackScore}/100")
        appendLine("- Surface & Cookies: ${result.scoreMatrix.surfaceScore}/100")
        appendLine()
        appendLine("## Prioritas Mitigasi Utama")
        result.executiveSummary.topRemediations.forEachIndexed { idx, rem ->
            appendLine("${idx + 1}. $rem")
        }
        appendLine()
        appendLine("## WAF & Tech Stack")
        appendLine("- WAF/CDN: ${result.wafInfo.providerName} (Keyakinan: ${result.wafInfo.confidence})")
        result.techStack.forEach { tech ->
            appendLine("- ${tech.category}: ${tech.name} (${tech.evidence})")
        }
        appendLine()
        appendLine("## Audit CORS Preflight")
        appendLine("- Status [${result.corsAudit.severity.label}]: ${result.corsAudit.summary}")
        result.tlsInfo?.let { tls ->
            appendLine()
            appendLine("## TLS / Sertifikat X.509")
            appendLine("- Protokol: ${tls.protocol} | Cipher: ${tls.cipherSuite}")
            appendLine("- Masa Berlaku: ${tls.validFrom} s/d ${tls.validUntil} (${tls.daysRemaining} hari lagi)")
            appendLine("- SHA-256: ${tls.sha256Fingerprint}")
        }
        appendLine()
        appendLine("## Analisis Header OWASP")
        result.headerChecks.forEach { check ->
            appendLine("- [${check.severity.label}] ${check.headerName}: ${check.summary}")
        }
    }
}
