package com.example.ui.viewmodel

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.data.academy.CyberAcademyEngine
import com.example.data.crypto.CryptoSecurityLab
import com.example.data.local.AuditReportEntity
import com.example.data.local.AuthorizationPreferences
import com.example.data.local.QwerDatabase
import com.example.data.local.SecurityRepository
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
import com.example.domain.model.ScanUiState
import com.example.domain.model.WebAuditResult
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

enum class CryptoSubTab { JWT, HASH, ENTROPY, CODEC }
enum class CodecMode { BASE64, URL, HEX, ROT13 }

class QwerViewModel(application: Application) : AndroidViewModel(application) {

    private val repository = SecurityRepository(
        webScanner = WebSecurityScanner(),
        reconScanner = NetworkReconScanner(),
        cryptoLab = CryptoSecurityLab(),
        academyEngine = CyberAcademyEngine(),
        auditReportDao = QwerDatabase.getInstance(application).auditReportDao(),
        authPrefs = AuthorizationPreferences(application)
    )

    val isRoeConfirmed: StateFlow<Boolean> = repository.isRoeConfirmed.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = false
    )

    val customTargets: StateFlow<List<String>> = repository.customTargets.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    val savedReports: StateFlow<List<AuditReportEntity>> = repository.savedReports.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptyList()
    )

    private val _targetInput = MutableStateFlow("qwer.dev")
    val targetInput: StateFlow<String> = _targetInput.asStateFlow()

    private val _showRoeDialog = MutableStateFlow(false)
    val showRoeDialog: StateFlow<Boolean> = _showRoeDialog.asStateFlow()

    private var pendingAuthorizedAction: (() -> Unit)? = null

    private val _webAuditState = MutableStateFlow<ScanUiState<WebAuditResult>>(ScanUiState.Idle)
    val webAuditState: StateFlow<ScanUiState<WebAuditResult>> = _webAuditState.asStateFlow()

    // API Endpoint Prober states
    private val _apiPathInput = MutableStateFlow("/.well-known/security.txt")
    val apiPathInput: StateFlow<String> = _apiPathInput.asStateFlow()

    private val _apiMethod = MutableStateFlow("GET")
    val apiMethod: StateFlow<String> = _apiMethod.asStateFlow()

    private val _apiProbeState = MutableStateFlow<ScanUiState<ApiProbeResult>>(ScanUiState.Idle)
    val apiProbeState: StateFlow<ScanUiState<ApiProbeResult>> = _apiProbeState.asStateFlow()

    // Recon states
    private val _reconDomainInput = MutableStateFlow("qwer.dev")
    val reconDomainInput: StateFlow<String> = _reconDomainInput.asStateFlow()

    private val _dnsReconState = MutableStateFlow<ScanUiState<DnsReconResult>>(ScanUiState.Idle)
    val dnsReconState: StateFlow<ScanUiState<DnsReconResult>> = _dnsReconState.asStateFlow()

    private val _ctSubdomainState = MutableStateFlow<ScanUiState<CtSubdomainResult>>(ScanUiState.Idle)
    val ctSubdomainState: StateFlow<ScanUiState<CtSubdomainResult>> = _ctSubdomainState.asStateFlow()

    private val _rdapState = MutableStateFlow<ScanUiState<RdapDomainInfo>>(ScanUiState.Idle)
    val rdapState: StateFlow<ScanUiState<RdapDomainInfo>> = _rdapState.asStateFlow()

    private val _portScanState = MutableStateFlow<ScanUiState<List<PortScanResult>>>(ScanUiState.Idle)
    val portScanState: StateFlow<ScanUiState<List<PortScanResult>>> = _portScanState.asStateFlow()

    private val _telemetryLogs = MutableStateFlow(
        listOf(
            "[SYS_BOOT] QWER Tactical Cyber Console v2.4 siap.",
            "[CRYPTO_CORE] SHA-256 / HMAC / CSPRNG & JWT Auditor aktif.",
            "[ROE_GATE] Menunggu konfirmasi lingkup otorisasi resmi..."
        )
    )
    val telemetryLogs: StateFlow<List<String>> = _telemetryLogs.asStateFlow()

    // Crypto Lab States
    private val _cryptoSubTab = MutableStateFlow(CryptoSubTab.JWT)
    val cryptoSubTab: StateFlow<CryptoSubTab> = _cryptoSubTab.asStateFlow()

    private val _jwtInput = MutableStateFlow(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJxd2VyLWFkbWluIiwiaXNzIjoicXdlci5kZXYiLCJyb2xlIjoiYXVkaXRvciIsImlhdCI6MTc2MDAwMDAwMH0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    )
    val jwtInput: StateFlow<String> = _jwtInput.asStateFlow()

    private val _jwtAuditResult = MutableStateFlow<JwtAuditResult?>(null)
    val jwtAuditResult: StateFlow<JwtAuditResult?> = _jwtAuditResult.asStateFlow()

    private val _hashInput = MutableStateFlow("qwer-security-payload")
    val hashInput: StateFlow<String> = _hashInput.asStateFlow()

    private val _hmacSecret = MutableStateFlow("qwer-hmac-key")
    val hmacSecret: StateFlow<String> = _hmacSecret.asStateFlow()

    private val _hashOutput = MutableStateFlow(repository.computeHashes("qwer-security-payload", "qwer-hmac-key"))
    val hashOutput: StateFlow<HashOutput> = _hashOutput.asStateFlow()

    private val _passwordInput = MutableStateFlow("Qwer!2026#CyberSec")
    val passwordInput: StateFlow<String> = _passwordInput.asStateFlow()

    private val _passwordAudit = MutableStateFlow(repository.auditPassword("Qwer!2026#CyberSec"))
    val passwordAudit: StateFlow<PasswordAuditResult> = _passwordAudit.asStateFlow()

    private val _codecMode = MutableStateFlow(CodecMode.BASE64)
    val codecMode: StateFlow<CodecMode> = _codecMode.asStateFlow()

    private val _codecInput = MutableStateFlow("QWER-Authorized-Pentest-Scope")
    val codecInput: StateFlow<String> = _codecInput.asStateFlow()

    private val _codecOutput = MutableStateFlow("")
    val codecOutput: StateFlow<String> = _codecOutput.asStateFlow()

    // Cyber Academy & Phishing Lab States
    val ctfMissions: List<CtfMission> = repository.getCtfMissions()
    val glossaryTerms: List<CyberTerm> = repository.getGlossaryTerms()
    val hygieneChecklist: List<Pair<String, String>> = repository.getHygieneChecklist()

    val solvedCtfIds: StateFlow<Set<String>> = repository.solvedCtfIds.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptySet()
    )

    val checkedHygieneIds: StateFlow<Set<String>> = repository.checkedHygieneIds.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = emptySet()
    )

    val academyXp: StateFlow<Int> = repository.solvedCtfIds.map { solved ->
        ctfMissions.filter { it.id in solved }.sumOf { it.xpReward }
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), 0)

    private val _selectedEducationLevel = MutableStateFlow(EducationLevel.SMA_SMK)
    val selectedEducationLevel: StateFlow<EducationLevel> = _selectedEducationLevel.asStateFlow()

    val educationModule: StateFlow<EducationModule> = _selectedEducationLevel.map { level ->
        repository.getEducationModule(level)
    }.stateIn(
        scope = viewModelScope,
        started = SharingStarted.WhileSubscribed(5000),
        initialValue = repository.getEducationModule(EducationLevel.SMA_SMK)
    )

    private val _phishingUrlInput = MutableStateFlow("http://login-dana-gratis.xyz/verify?kuota=1")
    val phishingUrlInput: StateFlow<String> = _phishingUrlInput.asStateFlow()

    private val _phishingAnalysis = MutableStateFlow<PhishingAnalysisResult?>(
        repository.analyzePhishingUrl("http://login-dana-gratis.xyz/verify?kuota=1")
    )
    val phishingAnalysis: StateFlow<PhishingAnalysisResult?> = _phishingAnalysis.asStateFlow()

    private val _snackbarEvents = MutableSharedFlow<String>(extraBufferCapacity = 4)
    val snackbarEvents = _snackbarEvents.asSharedFlow()

    private fun appendTelemetry(line: String) {
        val current = _telemetryLogs.value
        _telemetryLogs.value = (current + line).takeLast(14)
    }

    init {
        viewModelScope.launch {
            repository.lastTarget.collect { saved ->
                if (saved.isNotBlank() && _webAuditState.value is ScanUiState.Idle) {
                    _targetInput.value = saved
                    _reconDomainInput.value = saved.removePrefix("https://").removePrefix("http://").substringBefore("/")
                }
            }
        }
        _jwtAuditResult.value = repository.auditJwt(_jwtInput.value)
        _codecOutput.value = repository.encodeBase64(_codecInput.value)
    }

    fun updateTargetInput(value: String) {
        _targetInput.value = value
    }

    fun saveCurrentTargetAsCustomPreset() {
        val cleaned = _targetInput.value.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore("/")
        if (cleaned.isBlank() || !cleaned.contains(".")) {
            _snackbarEvents.tryEmit("Masukkan domain kustom yang valid terlebih dahulu.")
            return
        }
        viewModelScope.launch {
            repository.addCustomTarget(cleaned)
            appendTelemetry("[SCOPE_ADD] Target berizin '$cleaned' ditambahkan ke profil.")
            _snackbarEvents.tryEmit("Domain kustom '$cleaned' disimpan ke preset.")
        }
    }

    fun removeCustomPreset(target: String) {
        viewModelScope.launch {
            repository.removeCustomTarget(target)
        }
    }

    fun updateApiPathInput(path: String) {
        _apiPathInput.value = path
    }

    fun selectApiMethod(method: String) {
        _apiMethod.value = method
    }

    fun updateReconDomainInput(value: String) {
        _reconDomainInput.value = value
    }

    fun openRoeDialog() {
        _showRoeDialog.value = true
    }

    fun dismissRoeDialog() {
        pendingAuthorizedAction = null
        _showRoeDialog.value = false
    }

    fun confirmRoeAuthorization() {
        viewModelScope.launch {
            repository.confirmRoe(true)
            _showRoeDialog.value = false
            appendTelemetry("[ROE_VERIFIED] Otorisasi tertulis dikonfirmasi oleh operator.")
            val action = pendingAuthorizedAction
            pendingAuthorizedAction = null
            if (action != null) {
                action()
            } else {
                _snackbarEvents.tryEmit("Lingkup berizin aktif. Siap melakukan operasi.")
            }
        }
    }

    fun revokeRoeAuthorization() {
        viewModelScope.launch {
            repository.confirmRoe(false)
            appendTelemetry("[ROE_REVOKED] Lingkup otorisasi dinonaktifkan.")
            _snackbarEvents.tryEmit("Konfirmasi izin dicabut.")
        }
    }

    private fun requireAuthorized(action: () -> Unit) {
        if (isRoeConfirmed.value) {
            action()
        } else {
            pendingAuthorizedAction = action
            _showRoeDialog.value = true
        }
    }

    fun runWebAudit(overrideTarget: String? = null) {
        if (overrideTarget != null) {
            _targetInput.value = overrideTarget
        }
        val target = _targetInput.value.trim()
        if (target.isEmpty()) {
            _snackbarEvents.tryEmit("Masukkan URL atau domain target terlebih dahulu.")
            return
        }
        requireAuthorized {
            viewModelScope.launch {
                _telemetryLogs.value = emptyList()
                _webAuditState.value = ScanUiState.Loading
                val cleanHost = target.removePrefix("https://").removePrefix("http://").substringBefore("/")
                _reconDomainInput.value = cleanHost
                repository.runWebAudit(target, onTelemetry = ::appendTelemetry)
                    .onSuccess { audit -> _webAuditState.value = ScanUiState.Success(audit) }
                    .onFailure { err ->
                        appendTelemetry("[AUDIT_FAIL] ${err.message ?: "Koneksi gagal"}")
                        _webAuditState.value = ScanUiState.Error(
                            err.message ?: "Gagal menghubungi target. Periksa domain dan koneksi internet."
                        )
                    }
            }
        }
    }

    fun runApiProbe() {
        val base = _targetInput.value.trim()
        val path = _apiPathInput.value.trim().ifBlank { "/" }
        val method = _apiMethod.value
        requireAuthorized {
            viewModelScope.launch {
                _apiProbeState.value = ScanUiState.Loading
                appendTelemetry("[API_PROBE] $method $base$path ...")
                repository.probeApiEndpoint(base, path, method, onTelemetry = ::appendTelemetry)
                    .onSuccess {
                        appendTelemetry("[API_RESP] HTTP ${it.statusCode} (${it.latencyMs}ms)")
                        _apiProbeState.value = ScanUiState.Success(it)
                    }
                    .onFailure { err ->
                        appendTelemetry("[API_ERR] ${err.message}")
                        _apiProbeState.value = ScanUiState.Error(
                            err.message ?: "Gagal menguji endpoint API."
                        )
                    }
            }
        }
    }

    fun saveCurrentWebAudit() {
        val current = (_webAuditState.value as? ScanUiState.Success)?.data ?: return
        viewModelScope.launch {
            repository.saveWebAuditToVault(current)
            appendTelemetry("[VAULT_SYNC] Laporan ${current.host} diarsipkan ke SQLite Room.")
            _snackbarEvents.tryEmit("Ringkasan eksekutif ${current.host} disimpan ke Brankas.")
        }
    }

    fun formatWebAuditReport(result: WebAuditResult): String =
        repository.formatWebAuditMarkdown(result)

    fun runDnsRecon(overrideDomain: String? = null) {
        if (overrideDomain != null) {
            _reconDomainInput.value = overrideDomain
        }
        val domain = _reconDomainInput.value.trim()
        requireAuthorized {
            viewModelScope.launch {
                _dnsReconState.value = ScanUiState.Loading
                repository.runDnsRecon(domain, onTelemetry = ::appendTelemetry)
                    .onSuccess { _dnsReconState.value = ScanUiState.Success(it) }
                    .onFailure {
                        appendTelemetry("[DOH_ERR] ${it.message}")
                        _dnsReconState.value = ScanUiState.Error(
                            it.message ?: "Gagal melakukan resolusi DoH."
                        )
                    }
            }
        }
    }

    fun runCtSubdomainDiscovery() {
        val domain = _reconDomainInput.value.trim()
        requireAuthorized {
            viewModelScope.launch {
                _ctSubdomainState.value = ScanUiState.Loading
                repository.discoverCtSubdomains(domain, onTelemetry = ::appendTelemetry)
                    .onSuccess {
                        appendTelemetry("[CT_DONE] ${it.subdomains.size} subdomain unik ditemukan.")
                        _ctSubdomainState.value = ScanUiState.Success(it)
                    }
                    .onFailure {
                        appendTelemetry("[CT_ERR] ${it.message}")
                        _ctSubdomainState.value = ScanUiState.Error(
                            it.message ?: "Gagal mengambil data Certificate Transparency."
                        )
                    }
            }
        }
    }

    fun runRdapLookup() {
        val domain = _reconDomainInput.value.trim()
        requireAuthorized {
            viewModelScope.launch {
                _rdapState.value = ScanUiState.Loading
                appendTelemetry("[RDAP_QUERY] Mengambil registrasi IANA RDAP untuk $domain...")
                repository.lookupRdapDomain(domain)
                    .onSuccess {
                        appendTelemetry("[RDAP_DONE] Registrar: ${it.registrar} | DNSSEC=${it.dnssecSigned}")
                        _rdapState.value = ScanUiState.Success(it)
                    }
                    .onFailure {
                        appendTelemetry("[RDAP_ERR] ${it.message}")
                        _rdapState.value = ScanUiState.Error(
                            it.message ?: "Gagal mengambil data RDAP domain."
                        )
                    }
            }
        }
    }

    fun runPortProbe() {
        val domain = _reconDomainInput.value.trim()
        requireAuthorized {
            viewModelScope.launch {
                _portScanState.value = ScanUiState.Loading
                appendTelemetry("[TCP_PROBE] Memindai 11 port layanan terstandarisasi pada $domain...")
                repository.runPortProbe(domain)
                    .onSuccess { ports ->
                        val open = ports.count { it.isOpen }
                        appendTelemetry("[TCP_DONE] $open/${ports.size} port merespons koneksi TCP.")
                        _portScanState.value = ScanUiState.Success(ports)
                    }
                    .onFailure {
                        appendTelemetry("[TCP_ERR] ${it.message}")
                        _portScanState.value = ScanUiState.Error(
                            it.message ?: "Gagal melakukan probe port TCP."
                        )
                    }
            }
        }
    }

    fun saveCurrentReconToVault() {
        val dns = (_dnsReconState.value as? ScanUiState.Success)?.data ?: return
        val ports = (_portScanState.value as? ScanUiState.Success)?.data ?: emptyList()
        val ct = (_ctSubdomainState.value as? ScanUiState.Success)?.data
        val rdap = (_rdapState.value as? ScanUiState.Success)?.data
        viewModelScope.launch {
            repository.saveDnsReconToVault(dns, ports, ct, rdap)
            _snackbarEvents.tryEmit("Hasil Recon ${dns.domain} disimpan ke Brankas.")
        }
    }

    // Crypto Lab Actions
    fun selectCryptoSubTab(tab: CryptoSubTab) {
        _cryptoSubTab.value = tab
    }

    fun updateJwtInput(value: String) {
        _jwtInput.value = value
        _jwtAuditResult.value = if (value.isBlank()) null else repository.auditJwt(value)
    }

    fun updateHashInputs(payload: String, secret: String) {
        _hashInput.value = payload
        _hmacSecret.value = secret
        _hashOutput.value = repository.computeHashes(payload, secret)
    }

    fun updatePasswordInput(value: String) {
        _passwordInput.value = value
        _passwordAudit.value = repository.auditPassword(value)
    }

    fun generateRandomSecurePassword() {
        val generated = repository.generateSecureToken(24)
        updatePasswordInput(generated)
    }

    fun selectCodecMode(mode: CodecMode) {
        _codecMode.value = mode
        encodeCodecInput()
    }

    fun updateCodecInput(value: String) {
        _codecInput.value = value
    }

    fun encodeCodecInput() {
        val input = _codecInput.value
        _codecOutput.value = when (_codecMode.value) {
            CodecMode.BASE64 -> repository.encodeBase64(input)
            CodecMode.URL -> repository.encodeUrl(input)
            CodecMode.HEX -> repository.encodeHex(input)
            CodecMode.ROT13 -> repository.rot13(input)
        }
    }

    fun decodeCodecInput() {
        val input = _codecInput.value
        _codecOutput.value = when (_codecMode.value) {
            CodecMode.BASE64 -> repository.decodeBase64(input)
            CodecMode.URL -> repository.decodeUrl(input)
            CodecMode.HEX -> repository.decodeHex(input)
            CodecMode.ROT13 -> repository.rot13(input)
        }
    }

    fun updatePhishingUrlInput(value: String) {
        _phishingUrlInput.value = value
    }

    fun runPhishingAnalysis(overrideUrl: String? = null) {
        if (overrideUrl != null) {
            _phishingUrlInput.value = overrideUrl
        }
        val url = _phishingUrlInput.value.trim()
        if (url.isEmpty()) {
            _snackbarEvents.tryEmit("Masukkan URL atau tautan yang ingin diinspeksi.")
            return
        }
        val res = repository.analyzePhishingUrl(url)
        _phishingAnalysis.value = res
        appendTelemetry("[PHISH_GUARD] Analisis tautan ${res.host}: Risk=${res.riskScore}/100")
    }

    fun submitCtfAnswer(mission: CtfMission, rawAttempt: String) {
        val attempt = rawAttempt.trim()
        if (attempt.equals(mission.expectedAnswer, ignoreCase = true)) {
            viewModelScope.launch {
                repository.markCtfSolved(mission.id)
                appendTelemetry("[CTF_CAPTURED] ${mission.title} selesai (+${mission.xpReward} XP)!")
                _snackbarEvents.tryEmit("Flag Valid! +${mission.xpReward} XP ditambahkan.")
            }
        } else {
            _snackbarEvents.tryEmit("Jawaban belum tepat — cek Petunjuk atau pakai Lab Kripto.")
        }
    }

    fun toggleHygieneItem(itemId: String) {
        viewModelScope.launch {
            repository.toggleHygieneItem(itemId)
        }
    }

    fun selectEducationLevel(level: EducationLevel) {
        _selectedEducationLevel.value = level
        appendTelemetry("[ACADEMY_LVL] Mode pembelajaran disetel ke ${level.label}.")
    }

    fun rankForXp(xp: Int): String = repository.rankForXp(xp)

    fun deleteVaultReport(id: Long) {
        viewModelScope.launch {
            repository.deleteReport(id)
            _snackbarEvents.tryEmit("Laporan dihapus dari Brankas.")
        }
    }

    fun clearVault() {
        viewModelScope.launch {
            repository.clearVault()
            _snackbarEvents.tryEmit("Brankas audit dibersihkan.")
        }
    }

    fun notifyCopied(label: String) {
        _snackbarEvents.tryEmit("$label disalin ke clipboard.")
    }
}
