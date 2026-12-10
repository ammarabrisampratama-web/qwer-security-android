package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Api
import androidx.compose.material.icons.filled.Assessment
import androidx.compose.material.icons.filled.Layers
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.domain.model.ApiProbeResult
import com.example.domain.model.CorsAuditInfo
import com.example.domain.model.ExecutiveSummary
import com.example.domain.model.ScanUiState
import com.example.domain.model.TechStackItem
import com.example.domain.model.WafDetectionInfo
import com.example.ui.components.CyberCard
import com.example.ui.components.SeverityBadge
import com.example.ui.theme.CarbonBorder
import com.example.ui.theme.CarbonElevated
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.ObsidianVoid
import com.example.ui.theme.SeverityCritical
import com.example.ui.theme.SeverityHigh
import com.example.ui.theme.SeverityMedium
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@Composable
fun ExecutiveSummaryCard(summary: ExecutiveSummary) {
    CyberCard(highlightColor = CyberCyan.copy(alpha = 0.45f)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Assessment, contentDescription = null, tint = CyberCyan)
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Ringkasan Eksekutif",
                    style = MaterialTheme.typography.titleMedium,
                    color = TextPrimary
                )
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(CarbonElevated)
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            ) {
                Text(
                    text = summary.riskRating,
                    style = MaterialTheme.typography.labelSmall,
                    color = CyberEmerald,
                    fontWeight = FontWeight.Bold
                )
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
        Text(
            text = summary.summaryParagraph,
            style = MaterialTheme.typography.bodySmall,
            color = TextSecondary
        )
        Spacer(modifier = Modifier.height(10.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            CountChip("Kritis: ${summary.criticalCount}", SeverityCritical)
            CountChip("Tinggi: ${summary.highCount}", SeverityHigh)
            CountChip("Sedang: ${summary.mediumCount}", SeverityMedium)
        }
        Spacer(modifier = Modifier.height(10.dp))
        Text(
            text = "Prioritas Mitigasi:",
            style = MaterialTheme.typography.labelMedium,
            color = CyberEmerald
        )
        summary.topRemediations.forEachIndexed { index, item ->
            Text(
                text = "${index + 1}. $item",
                style = MaterialTheme.typography.bodySmall,
                color = TextPrimary,
                modifier = Modifier.padding(top = 3.dp)
            )
        }
    }
}

@Composable
fun WafTechCorsCard(
    wafInfo: WafDetectionInfo,
    techStack: List<TechStackItem>,
    corsAudit: CorsAuditInfo
) {
    CyberCard {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.Shield, contentDescription = null, tint = CyberEmerald)
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = "WAF, Tech Stack & Audit CORS",
                style = MaterialTheme.typography.titleMedium,
                color = TextPrimary
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("WAF / Edge Protection", style = MaterialTheme.typography.labelSmall, color = TextMuted)
                Text(wafInfo.providerName, style = MaterialTheme.typography.titleSmall, color = TextPrimary)
                if (wafInfo.evidenceHeaders.isNotEmpty()) {
                    Text(
                        text = wafInfo.evidenceHeaders.joinToString(" • "),
                        style = MaterialTheme.typography.labelSmall,
                        color = CyberCyan
                    )
                }
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background((if (wafInfo.detected) CyberEmerald else SeverityMedium).copy(alpha = 0.16f))
                    .padding(horizontal = 8.dp, vertical = 4.dp)
            ) {
                Text(
                    text = if (wafInfo.detected) "TERLINDUNGI" else "DIRECT",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (wafInfo.detected) CyberEmerald else SeverityMedium,
                    fontWeight = FontWeight.Bold
                )
            }
        }

        HorizontalDivider(modifier = Modifier.padding(vertical = 10.dp), color = CarbonBorder)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.Layers, contentDescription = null, tint = CyberCyan, modifier = Modifier.size(16.dp))
            Spacer(modifier = Modifier.width(6.dp))
            Text("Teknologi Terdeteksi", style = MaterialTheme.typography.titleSmall, color = TextPrimary)
        }
        Spacer(modifier = Modifier.height(6.dp))
        techStack.forEach { tech ->
            Text(
                text = "• ${tech.category}: ${tech.name} (${tech.evidence})",
                style = MaterialTheme.typography.bodySmall,
                color = TextSecondary,
                modifier = Modifier.padding(vertical = 1.dp)
            )
        }

        HorizontalDivider(modifier = Modifier.padding(vertical = 10.dp), color = CarbonBorder)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Uji Preflight CORS (${corsAudit.testedOrigin})",
                style = MaterialTheme.typography.titleSmall,
                color = TextPrimary,
                modifier = Modifier.weight(1f)
            )
            SeverityBadge(corsAudit.severity)
        }
        Spacer(modifier = Modifier.height(4.dp))
        Text(text = corsAudit.summary, style = MaterialTheme.typography.bodySmall, color = TextSecondary)
        if (corsAudit.allowOriginHeader != null) {
            Text(
                text = "ACAO: ${corsAudit.allowOriginHeader} | Credentials: ${corsAudit.allowCredentials}",
                style = MaterialTheme.typography.labelSmall,
                color = CyberCyan,
                modifier = Modifier.padding(top = 4.dp)
            )
        }
    }
}

@Composable
fun ApiEndpointProberCard(
    apiPath: String,
    apiMethod: String,
    apiProbeState: ScanUiState<ApiProbeResult>,
    onPathChanged: (String) -> Unit,
    onMethodSelected: (String) -> Unit,
    onRunProbe: () -> Unit
) {
    CyberCard(highlightColor = CyberCyan.copy(alpha = 0.45f)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.Api, contentDescription = null, tint = CyberCyan)
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = "Inspektor Endpoint API & CORS/CSP",
                style = MaterialTheme.typography.titleMedium,
                color = TextPrimary
            )
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(
            text = "Uji rute API spesifik pada target untuk memeriksa Cache-Control, Rate-Limit, CORS, dan tipe respons.",
            style = MaterialTheme.typography.bodySmall,
            color = TextSecondary
        )
        Spacer(modifier = Modifier.height(10.dp))
        OutlinedTextField(
            value = apiPath,
            onValueChange = onPathChanged,
            label = { Text("Path Endpoint (cth: /api/health)") },
            singleLine = true,
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = CyberCyan,
                unfocusedBorderColor = CarbonBorder,
                focusedLabelColor = CyberCyan,
                unfocusedLabelColor = TextSecondary,
                focusedTextColor = TextPrimary,
                unfocusedTextColor = TextPrimary
            ),
            modifier = Modifier
                .fillMaxWidth()
                .testTag("api_endpoint_input")
        )
        Spacer(modifier = Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            listOf("GET", "HEAD", "OPTIONS").forEach { m ->
                FilterChip(
                    selected = apiMethod == m,
                    onClick = { onMethodSelected(m) },
                    label = { Text(m, style = MaterialTheme.typography.labelSmall) },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = CyberCyan.copy(alpha = 0.2f),
                        selectedLabelColor = CyberCyan
                    ),
                    modifier = Modifier.testTag("api_method_${m.lowercase()}")
                )
            }
            Spacer(modifier = Modifier.weight(1f))
            Button(
                onClick = onRunProbe,
                enabled = apiProbeState !is ScanUiState.Loading,
                colors = ButtonDefaults.buttonColors(
                    containerColor = CyberCyan,
                    contentColor = ObsidianVoid
                ),
                modifier = Modifier
                    .height(48.dp)
                    .testTag("run_api_probe_button")
            ) {
                if (apiProbeState is ScanUiState.Loading) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        color = ObsidianVoid,
                        strokeWidth = 2.dp
                    )
                } else {
                    Text("Uji API", fontWeight = FontWeight.Bold)
                }
            }
        }

        when (apiProbeState) {
            is ScanUiState.Error -> {
                Spacer(modifier = Modifier.height(10.dp))
                Text(apiProbeState.message, style = MaterialTheme.typography.bodySmall, color = SeverityCritical)
            }
            is ScanUiState.Success -> {
                val res = apiProbeState.data
                Spacer(modifier = Modifier.height(12.dp))
                HorizontalDivider(color = CarbonBorder)
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "${res.method} ${res.endpointUrl} → HTTP ${res.statusCode} (${res.latencyMs}ms)",
                    style = MaterialTheme.typography.labelMedium,
                    color = CyberEmerald
                )
                Spacer(modifier = Modifier.height(6.dp))
                res.findings.forEach { finding ->
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 3.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(finding.title, style = MaterialTheme.typography.titleSmall, color = TextPrimary)
                            Text(finding.detail, style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        SeverityBadge(finding.severity)
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = res.bodyPreview,
                    style = MaterialTheme.typography.labelSmall,
                    color = CyberCyan,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(ObsidianVoid)
                        .padding(10.dp)
                )
            }
            else -> Unit
        }
    }
}

@Composable
private fun CountChip(text: String, color: androidx.compose.ui.graphics.Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.16f))
            .padding(horizontal = 8.dp, vertical = 4.dp)
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            fontWeight = FontWeight.Bold
        )
    }
}
