package com.example.ui.screens

import androidx.compose.foundation.background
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
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.EmojiEvents
import androidx.compose.material.icons.filled.Flag
import androidx.compose.material.icons.filled.LinkOff
import androidx.compose.material.icons.filled.MenuBook
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.domain.model.CtfMission
import com.example.domain.model.CyberTerm
import com.example.domain.model.EducationLevel
import com.example.domain.model.EducationModule
import com.example.domain.model.PhishingAnalysisResult
import com.example.ui.components.CtfMissionCard
import com.example.ui.components.CyberCard
import com.example.ui.components.EducationLevelCard
import com.example.ui.components.PulsingTelemetryDot
import com.example.ui.components.SeverityBadge
import com.example.ui.components.StaggeredCyberReveal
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
fun CyberAcademyScreen(
    selectedLevel: EducationLevel,
    educationModule: EducationModule,
    phishingUrlInput: String,
    phishingAnalysis: PhishingAnalysisResult?,
    ctfMissions: List<CtfMission>,
    solvedCtfIds: Set<String>,
    academyXp: Int,
    rankTitle: String,
    glossaryTerms: List<CyberTerm>,
    hygieneChecklist: List<Pair<String, String>>,
    checkedHygieneIds: Set<String>,
    onSelectLevel: (EducationLevel) -> Unit,
    onPhishingUrlChanged: (String) -> Unit,
    onRunPhishingCheck: (String?) -> Unit,
    onSubmitCtf: (CtfMission, String) -> Unit,
    onToggleHygiene: (String) -> Unit,
    onCopied: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val maxXp = remember(ctfMissions) { ctfMissions.sumOf { it.xpReward }.coerceAtLeast(1) }
    val sampleUrls = listOf(
        "http://login-dana-gratis.xyz/verify?kuota=1",
        "https://accounts.g00gle-security.tk/claim",
        "https://qwer.dev"
    )

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            StaggeredCyberReveal(index = 0) {
                CyberCard(highlightColor = CyberEmerald.copy(alpha = 0.55f)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                            Icon(Icons.Filled.EmojiEvents, contentDescription = null, tint = CyberEmerald)
                            Spacer(modifier = Modifier.width(8.dp))
                            Column {
                                Text(
                                    text = "QWER Cyber Academy (SD/MI – Kampus)",
                                    style = MaterialTheme.typography.titleMedium,
                                    color = TextPrimary
                                )
                                Text(
                                    text = "Rank: $rankTitle • ${solvedCtfIds.size}/${ctfMissions.size} Misi CTF Selesai",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = CyberCyan
                                )
                            }
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            PulsingTelemetryDot(color = CyberEmerald)
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = "$academyXp XP",
                                style = MaterialTheme.typography.titleSmall,
                                color = CyberEmerald,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(10.dp))
                    LinearProgressIndicator(
                        progress = { (academyXp.toFloat() / maxXp.toFloat()).coerceIn(0f, 1f) },
                        color = CyberEmerald,
                        trackColor = CarbonElevated,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(7.dp)
                            .clip(RoundedCornerShape(4.dp))
                    )
                }
            }
        }

        // Education Level Selector (SD/MI, SMP, SMA/SMK, Kuliah/Kampus)
        item {
            StaggeredCyberReveal(index = 1) {
                EducationLevelCard(
                    selectedLevel = selectedLevel,
                    module = educationModule,
                    onSelectLevel = onSelectLevel,
                    onTrySamplePhishing = { sample -> onRunPhishingCheck(sample) }
                )
            }
        }

        // Phishing Link Inspector
        item {
            StaggeredCyberReveal(index = 2) {
                CyberCard(highlightColor = CyberCyan.copy(alpha = 0.5f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.LinkOff, contentDescription = null, tint = CyberCyan)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Detektor Tautan Phishing & Link Palsu",
                            style = MaterialTheme.typography.titleMedium,
                            color = TextPrimary
                        )
                    }
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = "Tempel tautan mencurigakan dari WhatsApp/DM (hadiah kuota, game, login palsu, APK) untuk mendeteksi typosquatting, trik '@', dan TLD berisiko.",
                        style = MaterialTheme.typography.bodySmall,
                        color = TextSecondary
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    OutlinedTextField(
                        value = phishingUrlInput,
                        onValueChange = onPhishingUrlChanged,
                        label = { Text("Tempel Tautan / URL Mencurigakan") },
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
                            .testTag("phishing_url_input")
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        sampleUrls.forEachIndexed { idx, sample ->
                            val label = when (idx) {
                                0 -> "Contoh Scam Kuota"
                                1 -> "Contoh Typo Google"
                                else -> "qwer.dev (Resmi)"
                            }
                            FilterChip(
                                selected = phishingUrlInput == sample,
                                onClick = { onRunPhishingCheck(sample) },
                                label = { Text(label, style = MaterialTheme.typography.labelSmall) },
                                colors = FilterChipDefaults.filterChipColors(
                                    selectedContainerColor = CyberCyan.copy(alpha = 0.2f),
                                    selectedLabelColor = CyberCyan
                                )
                            )
                        }
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    Button(
                        onClick = { onRunPhishingCheck(null) },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = CyberCyan,
                            contentColor = ObsidianVoid
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                            .testTag("analyze_phishing_button")
                    ) {
                        Text("Periksa Keamanan Tautan", fontWeight = FontWeight.Bold)
                    }

                    phishingAnalysis?.let { res ->
                        Spacer(modifier = Modifier.height(12.dp))
                        val riskColor = when {
                            res.riskScore >= 55 -> SeverityCritical
                            res.riskScore >= 22 -> SeverityMedium
                            else -> CyberEmerald
                        }
                        Box(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(12.dp))
                                .background(ObsidianVoid)
                                .padding(12.dp)
                        ) {
                            Column {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = res.verdict,
                                        style = MaterialTheme.typography.labelMedium,
                                        color = riskColor,
                                        fontWeight = FontWeight.Bold,
                                        modifier = Modifier.weight(1f)
                                    )
                                    Text(
                                        text = "Risiko ${res.riskScore}/100",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = riskColor,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                Spacer(modifier = Modifier.height(6.dp))
                                Text(
                                    text = res.advice,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextPrimary
                                )
                                Spacer(modifier = Modifier.height(8.dp))
                                res.indicators.forEach { ind ->
                                    Row(
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .padding(vertical = 3.dp),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        Column(modifier = Modifier.weight(1f)) {
                                            Text(ind.title, style = MaterialTheme.typography.labelMedium, color = TextPrimary)
                                            Text(ind.detail, style = MaterialTheme.typography.bodySmall, color = TextSecondary)
                                        }
                                        Spacer(modifier = Modifier.width(8.dp))
                                        SeverityBadge(ind.severity)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // CTF Missions Header
        item {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 4.dp)) {
                Icon(Icons.Filled.Flag, contentDescription = null, tint = CyberEmerald, modifier = Modifier.size(20.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Misi Tantangan CTF (Capture The Flag)",
                    style = MaterialTheme.typography.titleMedium,
                    color = TextPrimary
                )
            }
        }

        itemsIndexed(ctfMissions, key = { _, m -> m.id }) { idx, mission ->
            StaggeredCyberReveal(index = idx + 3) {
                CtfMissionCard(
                    mission = mission,
                    solved = mission.id in solvedCtfIds,
                    onSubmit = { ans -> onSubmitCtf(mission, ans) },
                    onCopied = onCopied
                )
            }
        }

        // Personal Cyber Hygiene Checklist
        item {
            StaggeredCyberReveal(index = 4) {
                CyberCard(highlightColor = CyberEmerald.copy(alpha = 0.45f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Filled.VerifiedUser, contentDescription = null, tint = CyberEmerald)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "Checklist Keamanan Akun & HP (${checkedHygieneIds.size}/${hygieneChecklist.size})",
                            style = MaterialTheme.typography.titleMedium,
                            color = TextPrimary
                        )
                    }
                    Spacer(modifier = Modifier.height(8.dp))
                    hygieneChecklist.forEach { (id, label) ->
                        val checked = id in checkedHygieneIds
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onToggleHygiene(id) }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = checked,
                                onCheckedChange = { onToggleHygiene(id) },
                                colors = CheckboxDefaults.colors(
                                    checkedColor = CyberEmerald,
                                    uncheckedColor = TextSecondary
                                )
                            )
                            Text(
                                text = label,
                                style = MaterialTheme.typography.bodySmall,
                                color = if (checked) CyberEmerald else TextSecondary,
                                modifier = Modifier.weight(1f)
                            )
                        }
                    }
                }
            }
        }

        // Glossary
        item {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 4.dp)) {
                Icon(Icons.Filled.MenuBook, contentDescription = null, tint = CyberCyan, modifier = Modifier.size(20.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text(
                    text = "Kamus Hacker Etis (Bahasa Simpel)",
                    style = MaterialTheme.typography.titleMedium,
                    color = TextPrimary
                )
            }
        }

        itemsIndexed(glossaryTerms, key = { _, t -> t.term }) { _, item ->
            CyberCard {
                Text(item.term, style = MaterialTheme.typography.titleSmall, color = CyberCyan)
                Spacer(modifier = Modifier.height(4.dp))
                Text(item.simpleMeaning, style = MaterialTheme.typography.bodySmall, color = TextPrimary)
                Spacer(modifier = Modifier.height(4.dp))
                Text("Contoh nyata: ${item.realWorldExample}", style = MaterialTheme.typography.labelSmall, color = TextMuted)
            }
        }
    }
}
