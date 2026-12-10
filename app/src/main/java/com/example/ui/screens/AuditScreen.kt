package com.example.ui.screens

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AddCircleOutline
import androidx.compose.material.icons.filled.BookmarkAdd
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Cookie
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Https
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.Radar
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.model.ApiProbeResult
import com.example.domain.model.HeaderCheckResult
import com.example.domain.model.ScanUiState
import com.example.domain.model.Severity
import com.example.domain.model.WebAuditResult
import com.example.ui.components.AcademyQuickLaunchBanner
import com.example.ui.components.CopyableMonoBlock
import com.example.ui.components.CyberCard
import com.example.ui.components.LiveTelemetryTerminal
import com.example.ui.components.PulsingTelemetryDot
import com.example.ui.components.RoeStatusPill
import com.example.ui.components.SecurityScoreMatrixView
import com.example.ui.components.SecurityScoreRing
import com.example.ui.components.SeverityBadge
import com.example.ui.components.StaggeredCyberReveal
import com.example.ui.components.TacticalRadarSweep
import com.example.ui.theme.CarbonBorder
import com.example.ui.theme.CarbonElevated
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.ObsidianVoid
import com.example.ui.theme.SeverityCritical
import com.example.ui.theme.SeverityMedium
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@Composable
fun AuditScreen(
    targetInput: String,
    customTargets: List<String>,
    isRoeConfirmed: Boolean,
    auditState: ScanUiState<WebAuditResult>,
    telemetryLogs: List<String>,
    apiPath: String,
    apiMethod: String,
    apiProbeState: ScanUiState<ApiProbeResult>,
    onTargetChanged: (String) -> Unit,
    onSaveCustomPreset: () -> Unit,
    onRemoveCustomPreset: (String) -> Unit,
    onRunAudit: (String?) -> Unit,
    onToggleRoe: () -> Unit,
    onSaveToVault: () -> Unit,
    onShareReport: (WebAuditResult) -> Unit,
    onApiPathChanged: (String) -> Unit,
    onApiMethodSelected: (String) -> Unit,
    onRunApiProbe: () -> Unit,
    academyXp: Int,
    rankTitle: String,
    onOpenAcademy: () -> Unit,
    onCopied: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val defaultPresets = listOf("qwer.dev", "cloudflare.com", "example.com")

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            HeroCommandBanner(
                isRoeConfirmed = isRoeConfirmed,
                onToggleRoe = onToggleRoe
            )
        }

        item {
            AcademyQuickLaunchBanner(
                academyXp = academyXp,
                rankTitle = rankTitle,
                onOpenAcademy = onOpenAcademy
            )
        }

        item {
            CyberCard(highlightColor = CyberCyan.copy(alpha = 0.45f)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "PTES Target Assessment Scope",
                        style = MaterialTheme.typography.titleMedium,
                        color = TextPrimary
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        PulsingTelemetryDot(color = CyberEmerald)
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(
                            text = "SOC ONLINE",
                            style = MaterialTheme.typography.labelSmall,
                            color = CyberEmerald,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Inspeksi TLS X.509, WAF & Tech Stack, CORS Preflight, header OWASP ASVS, serta API Endpoint Prober.",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )
                Spacer(modifier = Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = targetInput,
                        onValueChange = onTargetChanged,
                        label = { Text(stringResource(R.string.target_url_label)) },
                        leadingIcon = {
                            Icon(
                                imageVector = Icons.Filled.Language,
                                contentDescription = "Domain Web",
                                tint = CyberEmerald
                            )
                        },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Uri,
                            imeAction = ImeAction.Go
                        ),
                        keyboardActions = KeyboardActions(onGo = { onRunAudit(null) }),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedBorderColor = CyberEmerald,
                            unfocusedBorderColor = CarbonBorder,
                            focusedLabelColor = CyberEmerald,
                            unfocusedLabelColor = TextSecondary,
                            focusedTextColor = TextPrimary,
                            unfocusedTextColor = TextPrimary,
                            cursorColor = CyberEmerald
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .testTag("audit_target_input")
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    IconButton(
                        onClick = onSaveCustomPreset,
                        modifier = Modifier
                            .size(48.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(CarbonElevated)
                            .testTag("save_custom_target_button")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.AddCircleOutline,
                            contentDescription = "Simpan Domain Kustom",
                            tint = CyberEmerald
                        )
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    customTargets.forEach { custom ->
                        FilterChip(
                            selected = targetInput.equals(custom, ignoreCase = true),
                            onClick = { onTargetChanged(custom) },
                            label = { Text(custom, style = MaterialTheme.typography.labelMedium) },
                            trailingIcon = {
                                Icon(
                                    imageVector = Icons.Filled.Close,
                                    contentDescription = "Hapus preset $custom",
                                    modifier = Modifier
                                        .size(14.dp)
                                        .clickable { onRemoveCustomPreset(custom) }
                                )
                            },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = CyberCyan.copy(alpha = 0.2f),
                                selectedLabelColor = CyberCyan,
                                containerColor = CarbonElevated,
                                labelColor = CyberCyan
                            ),
                            modifier = Modifier.testTag("custom_preset_${custom.replace(".", "_")}")
                        )
                    }
                    defaultPresets.forEach { preset ->
                        FilterChip(
                            selected = targetInput.equals(preset, ignoreCase = true),
                            onClick = { onTargetChanged(preset) },
                            label = {
                                Text(
                                    text = preset,
                                    style = MaterialTheme.typography.labelMedium
                                )
                            },
                            colors = FilterChipDefaults.filterChipColors(
                                selectedContainerColor = CyberEmerald.copy(alpha = 0.2f),
                                selectedLabelColor = CyberEmerald,
                                containerColor = CarbonElevated,
                                labelColor = TextSecondary
                            ),
                            modifier = Modifier.testTag("preset_${preset.replace(".", "_")}")
                        )
                    }
                }

                Spacer(modifier = Modifier.height(12.dp))
                Button(
                    onClick = { onRunAudit(null) },
                    enabled = auditState !is ScanUiState.Loading,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = CyberEmerald,
                        contentColor = ObsidianVoid
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
                        .testTag("run_web_audit_button")
                ) {
                    if (auditState is ScanUiState.Loading) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            color = ObsidianVoid,
                            strokeWidth = 2.dp
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(stringResource(R.string.scanning_web))
                    } else {
                        Icon(
                            imageVector = Icons.Filled.Radar,
                            contentDescription = "Mulai Audit Web",
                            modifier = Modifier.size(20.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = stringResource(R.string.scan_web_button),
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }

        item {
            ApiEndpointProberCard(
                apiPath = apiPath,
                apiMethod = apiMethod,
                apiProbeState = apiProbeState,
                onPathChanged = onApiPathChanged,
                onMethodSelected = onApiMethodSelected,
                onRunProbe = onRunApiProbe
            )
        }

        item {
            LiveTelemetryTerminal(
                logs = telemetryLogs,
                isScanning = auditState is ScanUiState.Loading || apiProbeState is ScanUiState.Loading
            )
        }

        when (auditState) {
            is ScanUiState.Idle -> {
                item {
                    StaggeredCyberReveal(index = 0) {
                        CyberCard {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Filled.Security,
                                    contentDescription = "Siap Audit",
                                    tint = CyberCyan,
                                    modifier = Modifier.size(28.dp)
                                )
                                Spacer(modifier = Modifier.width(12.dp))
                                Column {
                                    Text(
                                        text = "Pipeline Diagnostik PTES/OWASP Siap",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = TextPrimary
                                    )
                                    Text(
                                        text = "Tentukan target domain berizin atau pilih preset qwer.dev lalu jalankan audit untuk memicu Radar Telemetry & Matriks Skor 5-Dimensi.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = TextSecondary
                                    )
                                }
                            }
                        }
                    }
                }
            }

            is ScanUiState.Loading -> {
                item {
                    TacticalRadarSweep(
                        title = "Active Threat & Posture Telemetry (${targetInput.trim()})",
                        subtitle = "Menginspeksi TLS X.509, WAF/Edge, CORS Preflight & header OWASP ASVS…"
                    )
                }
            }

            is ScanUiState.Error -> {
                item {
                    StaggeredCyberReveal(index = 0) {
                        CyberCard(highlightColor = SeverityCritical) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(
                                    imageVector = Icons.Filled.Warning,
                                    contentDescription = "Error Audit",
                                    tint = SeverityCritical,
                                    modifier = Modifier.size(26.dp)
                                )
                                Spacer(modifier = Modifier.width(12.dp))
                                Column {
                                    Text(
                                        text = "Audit Tidak Dapat Diselesaikan",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = SeverityCritical
                                    )
                                    Text(
                                        text = auditState.message,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = TextSecondary
                                    )
                                }
                            }
                        }
                    }
                }
            }

            is ScanUiState.Success -> {
                val result = auditState.data
                item {
                    StaggeredCyberReveal(index = 0) {
                        ScoreOverviewCard(
                            result = result,
                            onSaveToVault = onSaveToVault,
                            onShareReport = { onShareReport(result) }
                        )
                    }
                }

                item {
                    StaggeredCyberReveal(index = 1) {
                        SecurityScoreMatrixView(matrix = result.scoreMatrix)
                    }
                }

                item {
                    StaggeredCyberReveal(index = 2) {
                        ExecutiveSummaryCard(summary = result.executiveSummary)
                    }
                }

                item {
                    StaggeredCyberReveal(index = 3) {
                        WafTechCorsCard(
                            wafInfo = result.wafInfo,
                            techStack = result.techStack,
                            corsAudit = result.corsAudit
                        )
                    }
                }

                result.tlsInfo?.let { tls ->
                    item {
                        StaggeredCyberReveal(index = 4) {
                            TlsCertificateCard(tls = tls, onCopied = onCopied)
                        }
                    }
                }

                if (result.redirectChain.isNotEmpty()) {
                    item {
                        StaggeredCyberReveal(index = 5) {
                            CyberCard {
                                Text(
                                    text = "Rantai Pengalihan (${result.redirectChain.size} Hop)",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = TextPrimary
                                )
                                Spacer(modifier = Modifier.height(8.dp))
                                result.redirectChain.forEachIndexed { idx, hop ->
                                    Text(
                                        text = "${idx + 1}. [${hop.statusCode}] ${hop.url} → ${hop.location ?: "-"}",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = CyberCyan,
                                        modifier = Modifier.padding(vertical = 2.dp)
                                    )
                                }
                            }
                        }
                    }
                }

                item {
                    Text(
                        text = "Analisis Header Keamanan OWASP (${result.headerChecks.size})",
                        style = MaterialTheme.typography.titleMedium,
                        color = TextPrimary,
                        modifier = Modifier.padding(top = 4.dp)
                    )
                }

                items(result.headerChecks, key = { it.headerName }) { check ->
                    HeaderCheckCard(check = check)
                }

                item {
                    StaggeredCyberReveal(index = 6) {
                        CookiesAndDisclosureCard(result = result)
                    }
                }
            }
        }
    }
}

@Composable
private fun HeroCommandBanner(
    isRoeConfirmed: Boolean,
    onToggleRoe: () -> Unit
) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(166.dp)
            .clip(MaterialTheme.shapes.large)
            .border(1.dp, CarbonBorder, MaterialTheme.shapes.large)
    ) {
        Image(
            painter = painterResource(id = R.drawable.img_qwer_hero_1796872714639),
            contentDescription = "Ilustrasi Pusat Komando Keamanan Siber Qwer",
            contentScale = ContentScale.Crop,
            modifier = Modifier.fillMaxSize()
        )
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(
                    Brush.verticalGradient(
                        colors = listOf(
                            ObsidianVoid.copy(alpha = 0.35f),
                            ObsidianVoid.copy(alpha = 0.92f)
                        )
                    )
                )
        )
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(16.dp),
            verticalArrangement = Arrangement.SpaceBetween
        ) {
            RoeStatusPill(isAuthorized = isRoeConfirmed, onClick = onToggleRoe)
            Column {
                Text(
                    text = stringResource(R.string.brand_header),
                    style = MaterialTheme.typography.headlineMedium,
                    color = TextPrimary
                )
                Text(
                    text = stringResource(R.string.brand_subtitle),
                    style = MaterialTheme.typography.bodySmall,
                    color = CyberCyan
                )
            }
        }
    }
}

@Composable
private fun ScoreOverviewCard(
    result: WebAuditResult,
    onSaveToVault: () -> Unit,
    onShareReport: () -> Unit
) {
    CyberCard(highlightColor = CyberEmerald.copy(alpha = 0.5f)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            SecurityScoreRing(score = result.score, grade = result.grade)
            Spacer(modifier = Modifier.width(16.dp))
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = result.host,
                    style = MaterialTheme.typography.titleMedium,
                    color = TextPrimary
                )
                Text(
                    text = result.finalUrl,
                    style = MaterialTheme.typography.labelSmall,
                    color = TextSecondary
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MetricChip("HTTP ${result.statusCode}", CyberEmerald)
                    MetricChip(result.protocol, CyberCyan)
                    MetricChip("${result.latencyMs}ms", TextSecondary)
                }
            }
        }
        Spacer(modifier = Modifier.height(14.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Button(
                onClick = onSaveToVault,
                colors = ButtonDefaults.buttonColors(
                    containerColor = CarbonElevated,
                    contentColor = CyberEmerald
                ),
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .testTag("save_web_audit_button")
            ) {
                Icon(Icons.Filled.BookmarkAdd, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.save_to_vault))
            }
            OutlinedButton(
                onClick = onShareReport,
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
                    .testTag("share_web_audit_button")
            ) {
                Icon(Icons.Filled.Share, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(6.dp))
                Text(stringResource(R.string.share_report))
            }
        }
    }
}

@Composable
private fun MetricChip(text: String, color: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(CarbonElevated)
            .padding(horizontal = 8.dp, vertical = 4.dp)
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = color
        )
    }
}

@Composable
private fun TlsCertificateCard(
    tls: com.example.domain.model.TlsCertInfo,
    onCopied: (String) -> Unit
) {
    CyberCard(highlightColor = if (tls.isStrongTls) CyberEmerald.copy(alpha = 0.4f) else SeverityMedium) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(
                    imageVector = Icons.Filled.Https,
                    contentDescription = "TLS Certificate",
                    tint = if (tls.isStrongTls) CyberEmerald else SeverityMedium
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Inspeksi TLS & Sertifikat X.509",
                    style = MaterialTheme.typography.titleMedium,
                    color = TextPrimary
                )
            }
            SeverityBadge(if (tls.isStrongTls) Severity.PASS else Severity.MEDIUM)
        }
        Spacer(modifier = Modifier.height(10.dp))
        KeyValueRow("Protokol", tls.protocol)
        KeyValueRow("Cipher Suite", tls.cipherSuite)
        KeyValueRow("Penerbit", tls.issuer)
        KeyValueRow("Berlaku s/d", "${tls.validUntil} (${tls.daysRemaining} hari lagi)")
        if (tls.subjectAltNames.isNotEmpty()) {
            KeyValueRow("SANs", tls.subjectAltNames.take(4).joinToString(", "))
        }
        if (tls.tlsWarnings.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            tls.tlsWarnings.forEach { warn ->
                Text(
                    text = "• $warn",
                    style = MaterialTheme.typography.bodySmall,
                    color = SeverityMedium
                )
            }
        }
        Spacer(modifier = Modifier.height(10.dp))
        CopyableMonoBlock(
            label = "SHA-256 Fingerprint",
            value = tls.sha256Fingerprint,
            onCopied = onCopied
        )
    }
}

@Composable
private fun HeaderCheckCard(check: HeaderCheckResult) {
    var expanded by remember { mutableStateOf(check.severity != Severity.PASS) }
    CyberCard {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { expanded = !expanded }
                .testTag("header_card_${check.headerName}"),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                modifier = Modifier.weight(1f),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = if (check.severity == Severity.PASS) Icons.Filled.CheckCircle else Icons.Filled.Warning,
                    contentDescription = check.severity.label,
                    tint = if (check.severity == Severity.PASS) CyberEmerald else SeverityMedium,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = check.headerName,
                    style = MaterialTheme.typography.titleSmall,
                    color = TextPrimary
                )
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                SeverityBadge(check.severity)
                Spacer(modifier = Modifier.width(6.dp))
                Icon(
                    imageVector = if (expanded) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                    contentDescription = "Detail Header",
                    tint = TextMuted
                )
            }
        }
        AnimatedVisibility(visible = expanded) {
            Column(modifier = Modifier.padding(top = 10.dp)) {
                Text(
                    text = check.summary,
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )
                if (!check.value.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = check.value,
                        style = MaterialTheme.typography.labelMedium,
                        color = CyberCyan,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(ObsidianVoid)
                            .padding(8.dp)
                    )
                }
                if (check.severity != Severity.PASS) {
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "Mitigasi: ${check.remediation}",
                        style = MaterialTheme.typography.bodySmall,
                        color = CyberEmerald
                    )
                }
            }
        }
    }
}

@Composable
private fun CookiesAndDisclosureCard(result: WebAuditResult) {
    CyberCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.Cookie, contentDescription = null, tint = CyberCyan)
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = "Cookie & Passive Discovery",
                style = MaterialTheme.typography.titleMedium,
                color = TextPrimary
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        if (result.cookieFindings.isEmpty()) {
            Text(
                text = "Tidak ada header Set-Cookie pada respons utama.",
                style = MaterialTheme.typography.bodySmall,
                color = TextSecondary
            )
        } else {
            result.cookieFindings.forEach { c ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(c.name, style = MaterialTheme.typography.titleSmall, color = TextPrimary)
                        Text(
                            text = "Secure=${c.hasSecure} • HttpOnly=${c.hasHttpOnly} • SameSite=${c.sameSite ?: "NONE"}",
                            style = MaterialTheme.typography.labelSmall,
                            color = TextSecondary
                        )
                    }
                    SeverityBadge(if (c.isCompliant) Severity.PASS else Severity.MEDIUM)
                }
            }
        }
        HorizontalDivider(modifier = Modifier.padding(vertical = 10.dp), color = CarbonBorder)
        KeyValueRow(
            "/.well-known/security.txt",
            if (result.disclosureFiles.hasSecurityTxt) "Tersedia (RFC 9116)" else "Tidak ditemukan"
        )
        result.disclosureFiles.securityTxtPreview?.let { preview ->
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = preview,
                style = MaterialTheme.typography.labelSmall,
                color = CyberCyan,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(ObsidianVoid)
                    .padding(8.dp)
            )
        }
        Spacer(modifier = Modifier.height(6.dp))
        KeyValueRow(
            "/robots.txt",
            if (result.disclosureFiles.hasRobotsTxt) {
                "Ditemukan (${result.disclosureFiles.robotsDisallowCount} Disallow)"
            } else {
                "Tidak ditemukan"
            }
        )
        if (result.disclosureFiles.robotsInterestingPaths.isNotEmpty()) {
            Text(
                text = "Path Disallow: ${result.disclosureFiles.robotsInterestingPaths.joinToString()}",
                style = MaterialTheme.typography.labelSmall,
                color = TextMuted
            )
        }
    }
}

@Composable
private fun KeyValueRow(label: String, value: String) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.bodySmall,
            color = TextMuted,
            modifier = Modifier.weight(0.38f)
        )
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            color = TextPrimary,
            modifier = Modifier.weight(0.62f)
        )
    }
}
