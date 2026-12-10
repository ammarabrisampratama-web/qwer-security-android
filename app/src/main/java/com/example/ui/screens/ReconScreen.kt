package com.example.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AccountTree
import androidx.compose.material.icons.filled.BookmarkAdd
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.DomainVerification
import androidx.compose.material.icons.filled.Hub
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.model.CtSubdomainResult
import com.example.domain.model.DnsReconResult
import com.example.domain.model.PortScanResult
import com.example.domain.model.RdapDomainInfo
import com.example.domain.model.ScanUiState
import com.example.domain.model.Severity
import com.example.ui.components.CyberCard
import com.example.ui.components.LiveTelemetryTerminal
import com.example.ui.components.PulsingTelemetryDot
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

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ReconScreen(
    domainInput: String,
    dnsState: ScanUiState<DnsReconResult>,
    ctState: ScanUiState<CtSubdomainResult>,
    rdapState: ScanUiState<RdapDomainInfo>,
    portState: ScanUiState<List<PortScanResult>>,
    telemetryLogs: List<String>,
    onDomainChanged: (String) -> Unit,
    onRunDnsRecon: () -> Unit,
    onRunCtDiscovery: () -> Unit,
    onRunRdapLookup: () -> Unit,
    onRunPortProbe: () -> Unit,
    onSaveReconToVault: () -> Unit,
    onCopied: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val clipboard = LocalClipboardManager.current
    val isAnyReconLoading = dnsState is ScanUiState.Loading ||
        ctState is ScanUiState.Loading ||
        rdapState is ScanUiState.Loading ||
        portState is ScanUiState.Loading

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            CyberCard(highlightColor = CyberCyan.copy(alpha = 0.45f)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.Dns, contentDescription = null, tint = CyberCyan)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "PTES Attack Surface Recon",
                            style = MaterialTheme.typography.titleMedium,
                            color = TextPrimary
                        )
                    }
                    PulsingTelemetryDot(color = if (isAnyReconLoading) CyberEmerald else CyberCyan)
                }
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = "Mengaudit DoH (SPF/DMARC/CAA), menemukan subdomain publik via Certificate Transparency (crt.sh), kepemilikan RDAP, dan probe port berizin.",
                    style = MaterialTheme.typography.bodySmall,
                    color = TextSecondary
                )
                Spacer(modifier = Modifier.height(12.dp))
                OutlinedTextField(
                    value = domainInput,
                    onValueChange = onDomainChanged,
                    label = { Text("Domain Target (cth: qwer.dev)") },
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
                        .testTag("recon_domain_input")
                )
                Spacer(modifier = Modifier.height(12.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Button(
                        onClick = onRunDnsRecon,
                        enabled = dnsState !is ScanUiState.Loading,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = CyberCyan,
                            contentColor = ObsidianVoid
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("run_dns_recon_button")
                    ) {
                        if (dnsState is ScanUiState.Loading) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), color = ObsidianVoid, strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Filled.Hub, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Audit DNS", fontWeight = FontWeight.Bold)
                        }
                    }

                    Button(
                        onClick = onRunCtDiscovery,
                        enabled = ctState !is ScanUiState.Loading,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = CyberEmerald,
                            contentColor = ObsidianVoid
                        ),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("run_ct_subdomain_button")
                    ) {
                        if (ctState is ScanUiState.Loading) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), color = ObsidianVoid, strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Filled.AccountTree, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Subdomain", fontWeight = FontWeight.Bold)
                        }
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedButton(
                        onClick = onRunRdapLookup,
                        enabled = rdapState !is ScanUiState.Loading,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("run_rdap_button")
                    ) {
                        if (rdapState is ScanUiState.Loading) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), color = CyberCyan, strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Filled.DomainVerification, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("RDAP Domain")
                        }
                    }

                    OutlinedButton(
                        onClick = onRunPortProbe,
                        enabled = portState !is ScanUiState.Loading,
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                            .testTag("run_port_probe_button")
                    ) {
                        if (portState is ScanUiState.Loading) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), color = CyberEmerald, strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Filled.Lan, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(6.dp))
                            Text("Probe Port")
                        }
                    }
                }
            }
        }

        if (isAnyReconLoading) {
            item {
                TacticalRadarSweep(
                    title = "Active Recon & Enumeration (${domainInput.trim()})",
                    subtitle = "Menjalankan DoH, Certificate Transparency, RDAP & Probe Port TCP…"
                )
            }
        }

        item {
            LiveTelemetryTerminal(
                logs = telemetryLogs,
                isScanning = isAnyReconLoading
            )
        }

        when (rdapState) {
            is ScanUiState.Error -> {
                item {
                    CyberCard(highlightColor = SeverityCritical) {
                        Text(rdapState.message, color = SeverityCritical, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            is ScanUiState.Success -> {
                val rdap = rdapState.data
                item {
                    StaggeredCyberReveal(index = 0) {
                        CyberCard(highlightColor = CyberCyan.copy(alpha = 0.45f)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("RDAP Kepemilikan (${rdap.domain})", style = MaterialTheme.typography.titleMedium, color = TextPrimary)
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(6.dp))
                                    .background((if (rdap.dnssecSigned) CyberEmerald else SeverityMedium).copy(alpha = 0.16f))
                                    .padding(horizontal = 8.dp, vertical = 4.dp)
                            ) {
                                Text(
                                    text = if (rdap.dnssecSigned) "DNSSEC ON" else "DNSSEC OFF",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (rdap.dnssecSigned) CyberEmerald else SeverityMedium,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        Text("Registrar: ${rdap.registrar}", style = MaterialTheme.typography.bodySmall, color = TextPrimary)
                        Text(
                            text = "Terdaftar: ${rdap.createdDate ?: "-"} • Kedaluwarsa: ${rdap.expiresDate ?: "-"}",
                            style = MaterialTheme.typography.labelSmall,
                            color = CyberCyan
                        )
                        if (rdap.nameservers.isNotEmpty()) {
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = "Nameserver: ${rdap.nameservers.joinToString()}",
                                style = MaterialTheme.typography.labelSmall,
                                color = TextSecondary
                            )
                        }
                        if (rdap.statusFlags.isNotEmpty()) {
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = "Status EPP: ${rdap.statusFlags.take(3).joinToString(", ")}",
                                style = MaterialTheme.typography.labelSmall,
                                color = TextMuted
                            )
                        }
                    }
                    }
                }
            }
            else -> Unit
        }

        when (ctState) {
            is ScanUiState.Error -> {
                item {
                    CyberCard(highlightColor = SeverityCritical) {
                        Text(ctState.message, color = SeverityCritical, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }
            is ScanUiState.Success -> {
                val ct = ctState.data
                item {
                    StaggeredCyberReveal(index = 1) {
                        CyberCard(highlightColor = CyberEmerald.copy(alpha = 0.45f)) {
                        Text(
                            text = "Subdomain CT-Log (${ct.subdomains.size} unik dari ${ct.totalCertEntries} sertifikat)",
                            style = MaterialTheme.typography.titleMedium,
                            color = TextPrimary
                        )
                        Text(
                            text = "Sumber crt.sh • ${ct.queryTimeMs}ms • Ketuk subdomain untuk menyalin",
                            style = MaterialTheme.typography.labelSmall,
                            color = TextSecondary
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        if (ct.subdomains.isEmpty()) {
                            Text("Tidak ditemukan subdomain publik pada log CT.", style = MaterialTheme.typography.bodySmall, color = TextMuted)
                        } else {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp)
                            ) {
                                ct.subdomains.forEach { sub ->
                                    Box(
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(8.dp))
                                            .background(ObsidianVoid)
                                            .clickable {
                                                clipboard.setText(AnnotatedString(sub.hostname))
                                                onCopied(sub.hostname)
                                            }
                                            .padding(horizontal = 10.dp, vertical = 6.dp)
                                    ) {
                                        Text(
                                            text = "${sub.hostname} (${sub.issuerCount})",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = CyberCyan
                                        )
                                    }
                                }
                            }
                        }
                    }
                    }
                }
            }
            else -> Unit
        }

        when (dnsState) {
            is ScanUiState.Error -> {
                item {
                    CyberCard(highlightColor = SeverityCritical) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Warning, contentDescription = null, tint = SeverityCritical)
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(dnsState.message, color = TextPrimary, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }

            is ScanUiState.Success -> {
                val recon = dnsState.data
                item {
                    StaggeredCyberReveal(index = 2) {
                        CyberCard(highlightColor = CyberEmerald.copy(alpha = 0.45f)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column {
                                Text(
                                    text = "Audit Keamanan Email & CAA",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = TextPrimary
                                )
                                Text(
                                    text = "${recon.domain} • ${recon.queryTimeMs}ms via DoH",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = TextSecondary
                                )
                            }
                            Button(
                                onClick = onSaveReconToVault,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = CarbonElevated,
                                    contentColor = CyberEmerald
                                ),
                                modifier = Modifier
                                    .height(48.dp)
                                    .testTag("save_recon_button")
                            ) {
                                Icon(Icons.Filled.BookmarkAdd, contentDescription = stringResource(R.string.save_to_vault), modifier = Modifier.size(18.dp))
                            }
                        }
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            DnsDefensePill("SPF", recon.emailAudit.hasSpf)
                            DnsDefensePill("DMARC", recon.emailAudit.hasDmarc)
                            DnsDefensePill("CAA", recon.emailAudit.hasCaa)
                        }
                        Spacer(modifier = Modifier.height(10.dp))
                        recon.emailAudit.summaryNotes.forEach { note ->
                            Text(
                                text = "• $note",
                                style = MaterialTheme.typography.bodySmall,
                                color = TextSecondary,
                                modifier = Modifier.padding(vertical = 2.dp)
                            )
                        }
                    }
                    }
                }

                item {
                    Text(
                        text = "Catatan DNS Terdeteksi (${recon.records.size})",
                        style = MaterialTheme.typography.titleSmall,
                        color = TextPrimary
                    )
                }

                items(recon.records) { rec ->
                    CyberCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Box(
                                modifier = Modifier
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(CyberCyan.copy(alpha = 0.18f))
                                    .padding(horizontal = 8.dp, vertical = 4.dp)
                            ) {
                                Text(
                                    text = rec.type,
                                    style = MaterialTheme.typography.labelSmall,
                                    color = CyberCyan,
                                    fontWeight = FontWeight.Bold
                                )
                            }
                            Text(
                                text = "TTL ${rec.ttl}s",
                                style = MaterialTheme.typography.labelSmall,
                                color = TextMuted
                            )
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = rec.data,
                            style = MaterialTheme.typography.labelMedium,
                            color = TextPrimary
                        )
                    }
                }
            }

            else -> Unit
        }

        when (portState) {
            is ScanUiState.Error -> {
                item {
                    CyberCard(highlightColor = SeverityCritical) {
                        Text(portState.message, color = SeverityCritical, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }

            is ScanUiState.Success -> {
                val ports = portState.data
                val openCount = ports.count { it.isOpen }
                item {
                    Text(
                        text = "Hasil Probe Port TCP ($openCount/${ports.size} Terbuka)",
                        style = MaterialTheme.typography.titleMedium,
                        color = TextPrimary,
                        modifier = Modifier.padding(top = 6.dp)
                    )
                }
                items(ports, key = { it.port }) { port ->
                    CyberCard(
                        highlightColor = if (port.isOpen && port.severity != Severity.PASS) {
                            SeverityMedium.copy(alpha = 0.6f)
                        } else {
                            CarbonBorder
                        }
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Port ${port.port} • ${port.serviceName}",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = TextPrimary
                                )
                                Text(
                                    text = if (port.isOpen) "TERBUKA (${port.latencyMs}ms)" else "TERTUTUP / FILTERED",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (port.isOpen) CyberEmerald else TextMuted
                                )
                            }
                            SeverityBadge(port.severity)
                        }
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = port.riskNote,
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondary
                        )
                        port.banner?.let { banner ->
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = "Banner: $banner",
                                style = MaterialTheme.typography.labelSmall,
                                color = CyberCyan,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(6.dp))
                                    .background(ObsidianVoid)
                                    .padding(8.dp)
                            )
                        }
                    }
                }
            }

            else -> Unit
        }
    }
}

@Composable
private fun DnsDefensePill(label: String, enabled: Boolean) {
    val color = if (enabled) CyberEmerald else SeverityMedium
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(color.copy(alpha = 0.16f))
            .padding(horizontal = 10.dp, vertical = 5.dp)
    ) {
        Text(
            text = "$label: ${if (enabled) "AKTIF" else "TIDAK ADA"}",
            style = MaterialTheme.typography.labelSmall,
            color = color,
            fontWeight = FontWeight.Bold
        )
    }
}
