package com.example.domain.model

enum class Severity(val label: String, val weight: Int) {
    CRITICAL("KRITIS", 4),
    HIGH("TINGGI", 3),
    MEDIUM("SEDANG", 2),
    LOW("RENDAH", 1),
    PASS("AMAN", 0)
}

data class HeaderCheckResult(
    val headerName: String,
    val present: Boolean,
    val value: String?,
    val severity: Severity,
    val summary: String,
    val remediation: String
)

data class TlsCertInfo(
    val protocol: String,
    val cipherSuite: String,
    val subject: String,
    val issuer: String,
    val validFrom: String,
    val validUntil: String,
    val daysRemaining: Long,
    val sha256Fingerprint: String,
    val subjectAltNames: List<String>,
    val isStrongTls: Boolean,
    val tlsWarnings: List<String>
)

data class RedirectHop(
    val url: String,
    val statusCode: Int,
    val location: String?
)

data class CookieSecurityInfo(
    val name: String,
    val hasSecure: Boolean,
    val hasHttpOnly: Boolean,
    val sameSite: String?,
    val isCompliant: Boolean
)

data class DisclosureFilesInfo(
    val hasSecurityTxt: Boolean,
    val securityTxtPreview: String?,
    val hasRobotsTxt: Boolean,
    val robotsDisallowCount: Int,
    val robotsInterestingPaths: List<String>
)

data class WafDetectionInfo(
    val detected: Boolean,
    val providerName: String,
    val confidence: String,
    val evidenceHeaders: List<String>
)

data class TechStackItem(
    val name: String,
    val category: String,
    val evidence: String
)

data class CorsAuditInfo(
    val testedOrigin: String,
    val allowOriginHeader: String?,
    val allowCredentials: Boolean,
    val allowMethods: String?,
    val reflectsUntrustedOrigin: Boolean,
    val isWildcardWithCredentials: Boolean,
    val severity: Severity,
    val summary: String,
    val remediation: String
)

data class ScoreMatrix(
    val tlsScore: Int,
    val headersScore: Int,
    val corsScore: Int,
    val wafStackScore: Int,
    val surfaceScore: Int
)

data class ExecutiveSummary(
    val riskRating: String,
    val criticalCount: Int,
    val highCount: Int,
    val mediumCount: Int,
    val topRemediations: List<String>,
    val summaryParagraph: String
)

data class WebAuditResult(
    val targetUrl: String,
    val finalUrl: String,
    val host: String,
    val statusCode: Int,
    val protocol: String,
    val latencyMs: Long,
    val serverBanner: String?,
    val poweredByBanner: String?,
    val score: Int,
    val grade: String,
    val scoreMatrix: ScoreMatrix,
    val executiveSummary: ExecutiveSummary,
    val wafInfo: WafDetectionInfo,
    val techStack: List<TechStackItem>,
    val corsAudit: CorsAuditInfo,
    val tlsInfo: TlsCertInfo?,
    val redirectChain: List<RedirectHop>,
    val headerChecks: List<HeaderCheckResult>,
    val cookieFindings: List<CookieSecurityInfo>,
    val disclosureFiles: DisclosureFilesInfo,
    val rawHeaders: Map<String, String>,
    val timestampMillis: Long = System.currentTimeMillis()
)

data class ApiProbeFinding(
    val title: String,
    val severity: Severity,
    val detail: String
)

data class ApiProbeResult(
    val endpointUrl: String,
    val method: String,
    val statusCode: Int,
    val latencyMs: Long,
    val contentType: String?,
    val cacheControl: String?,
    val rateLimitInfo: String?,
    val corsAllowOrigin: String?,
    val cspHeader: String?,
    val bodyPreview: String,
    val findings: List<ApiProbeFinding>
)

data class DnsRecordItem(
    val name: String,
    val type: String,
    val ttl: Int,
    val data: String
)

data class EmailSecurityAudit(
    val hasSpf: Boolean,
    val spfRecord: String?,
    val hasDmarc: Boolean,
    val dmarcRecord: String?,
    val hasCaa: Boolean,
    val caaRecords: List<String>,
    val summaryNotes: List<String>
)

data class DnsReconResult(
    val domain: String,
    val records: List<DnsRecordItem>,
    val emailAudit: EmailSecurityAudit,
    val queryTimeMs: Long,
    val timestampMillis: Long = System.currentTimeMillis()
)

data class CtSubdomainItem(
    val hostname: String,
    val issuerCount: Int
)

data class CtSubdomainResult(
    val domain: String,
    val subdomains: List<CtSubdomainItem>,
    val totalCertEntries: Int,
    val queryTimeMs: Long
)

data class RdapDomainInfo(
    val domain: String,
    val registrar: String,
    val createdDate: String?,
    val updatedDate: String?,
    val expiresDate: String?,
    val statusFlags: List<String>,
    val dnssecSigned: Boolean,
    val nameservers: List<String>
)

data class PortScanResult(
    val port: Int,
    val serviceName: String,
    val isOpen: Boolean,
    val latencyMs: Long,
    val banner: String?,
    val riskNote: String,
    val severity: Severity
)

data class JwtFinding(
    val title: String,
    val severity: Severity,
    val detail: String
)

data class JwtAuditResult(
    val validStructure: Boolean,
    val headerJson: String,
    val payloadJson: String,
    val signatureHexPreview: String,
    val algorithm: String,
    val issuer: String?,
    val subject: String?,
    val expiresAtFormatted: String?,
    val isExpired: Boolean?,
    val findings: List<JwtFinding>
)

data class PasswordAuditResult(
    val length: Int,
    val entropyBits: Double,
    val strengthLabel: String,
    val crackTimeEstimate: String,
    val charsetSize: Int,
    val hasLower: Boolean,
    val hasUpper: Boolean,
    val hasDigit: Boolean,
    val hasSymbol: Boolean,
    val recommendations: List<String>
)

data class HashOutput(
    val md5: String,
    val sha1: String,
    val sha256: String,
    val sha512: String,
    val hmacSha256: String?
)

data class PhishingIndicator(
    val title: String,
    val severity: Severity,
    val detail: String
)

data class PhishingAnalysisResult(
    val normalizedUrl: String,
    val host: String,
    val riskScore: Int,
    val verdict: String,
    val isSafeLikely: Boolean,
    val indicators: List<PhishingIndicator>,
    val advice: String
)

data class CtfMission(
    val id: String,
    val title: String,
    val category: String,
    val xpReward: Int,
    val briefing: String,
    val artifact: String,
    val hint: String,
    val expectedAnswer: String
)

data class CyberTerm(
    val term: String,
    val simpleMeaning: String,
    val realWorldExample: String
)

enum class EducationLevel(val label: String, val badge: String) {
    SD_MI("SD / MI", "Dasar Keamanan Anak"),
    SMP("SMP", "Remaja & Sosmed Aman"),
    SMA_SMK("SMA / SMK", "Etika Siber & CTF"),
    KAMPUS("Kuliah / Kampus", "AppSec, OWASP & PTES")
}

data class EducationModule(
    val level: EducationLevel,
    val headline: String,
    val points: List<String>,
    val samplePhishingUrl: String
)

sealed interface ScanUiState<out T> {
    data object Idle : ScanUiState<Nothing>
    data object Loading : ScanUiState<Nothing>
    data class Success<T>(val data: T) : ScanUiState<T>
    data class Error(val message: String) : ScanUiState<Nothing>
}
