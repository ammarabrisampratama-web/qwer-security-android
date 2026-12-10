package com.example.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.School
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.domain.model.CtfMission
import com.example.domain.model.EducationLevel
import com.example.domain.model.EducationModule
import com.example.domain.model.Severity
import com.example.ui.theme.CarbonBorder
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.ObsidianVoid
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary

@Composable
fun AcademyQuickLaunchBanner(
    academyXp: Int,
    rankTitle: String,
    onOpenAcademy: () -> Unit
) {
    CyberCard(highlightColor = CyberEmerald.copy(alpha = 0.55f)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.weight(1f)
            ) {
                Icon(Icons.Filled.School, contentDescription = null, tint = CyberEmerald)
                Spacer(modifier = Modifier.width(8.dp))
                Column {
                    Text(
                        text = "Akademi Siber: SD/MI – Kampus",
                        style = MaterialTheme.typography.titleSmall,
                        color = TextPrimary,
                        fontWeight = FontWeight.Bold
                    )
                    Text(
                        text = "Detektor Phishing, 5 Misi CTF & Kamus Hacker • $academyXp XP ($rankTitle)",
                        style = MaterialTheme.typography.labelSmall,
                        color = CyberCyan
                    )
                }
            }
            Spacer(modifier = Modifier.width(8.dp))
            Button(
                onClick = onOpenAcademy,
                colors = ButtonDefaults.buttonColors(
                    containerColor = CyberEmerald,
                    contentColor = ObsidianVoid
                ),
                modifier = Modifier
                    .height(48.dp)
                    .testTag("open_academy_quick_button")
            ) {
                Text("Buka", fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
fun EducationLevelCard(
    selectedLevel: EducationLevel,
    module: EducationModule,
    onSelectLevel: (EducationLevel) -> Unit,
    onTrySamplePhishing: (String) -> Unit
) {
    CyberCard(highlightColor = CyberCyan.copy(alpha = 0.52f)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Filled.School, contentDescription = null, tint = CyberCyan)
            Spacer(modifier = Modifier.width(8.dp))
            Column {
                Text(
                    text = "Pilih Jenjang Belajar (SD/MI – Kampus)",
                    style = MaterialTheme.typography.titleMedium,
                    color = TextPrimary
                )
                Text(
                    text = "${selectedLevel.label} • ${selectedLevel.badge}",
                    style = MaterialTheme.typography.labelSmall,
                    color = CyberEmerald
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
            EducationLevel.entries.forEach { level ->
                val isSelected = level == selectedLevel
                FilterChip(
                    selected = isSelected,
                    onClick = { onSelectLevel(level) },
                    label = {
                        Text(
                            text = level.label,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium
                        )
                    },
                    colors = FilterChipDefaults.filterChipColors(
                        selectedContainerColor = CyberEmerald.copy(alpha = 0.22f),
                        selectedLabelColor = CyberEmerald
                    ),
                    modifier = Modifier.testTag("edu_level_${level.name.lowercase()}")
                )
            }
        }
        Spacer(modifier = Modifier.height(10.dp))
        Text(
            text = module.headline,
            style = MaterialTheme.typography.titleSmall,
            color = CyberCyan,
            fontWeight = FontWeight.Bold
        )
        Spacer(modifier = Modifier.height(6.dp))
        module.points.forEachIndexed { index, point ->
            Text(
                text = "${index + 1}. $point",
                style = MaterialTheme.typography.bodySmall,
                color = TextSecondary,
                modifier = Modifier.padding(vertical = 2.dp)
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        OutlinedButton(
            onClick = { onTrySamplePhishing(module.samplePhishingUrl) },
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
                .testTag("try_sample_level_phishing")
        ) {
            Text(
                text = "Coba Cek Contoh Link (${selectedLevel.label})",
                color = CyberEmerald,
                fontWeight = FontWeight.SemiBold
            )
        }
    }
}

@Composable
fun CtfMissionCard(
    mission: CtfMission,
    solved: Boolean,
    onSubmit: (String) -> Unit,
    onCopied: (String) -> Unit
) {
    var answer by remember(mission.id) { mutableStateOf(if (solved) mission.expectedAnswer else "") }
    var showHint by remember(mission.id) { mutableStateOf(false) }

    CyberCard(highlightColor = if (solved) CyberEmerald.copy(alpha = 0.7f) else CarbonBorder) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(mission.category, style = MaterialTheme.typography.labelSmall, color = CyberCyan)
                Text(mission.title, style = MaterialTheme.typography.titleSmall, color = TextPrimary)
            }
            if (solved) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        Icons.Filled.CheckCircle,
                        contentDescription = "Selesai",
                        tint = CyberEmerald,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text(
                        text = "DONE",
                        style = MaterialTheme.typography.labelSmall,
                        color = CyberEmerald,
                        fontWeight = FontWeight.Bold
                    )
                }
            } else {
                SeverityBadge(Severity.LOW)
            }
        }
        Spacer(modifier = Modifier.height(6.dp))
        Text(mission.briefing, style = MaterialTheme.typography.bodySmall, color = TextSecondary)
        Spacer(modifier = Modifier.height(8.dp))
        CopyableMonoBlock(
            label = "Artefak Misi (+${mission.xpReward} XP)",
            value = mission.artifact,
            onCopied = onCopied
        )
        Spacer(modifier = Modifier.height(8.dp))
        if (!solved) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = answer,
                    onValueChange = { answer = it },
                    label = { Text("Masukkan Flag / Jawaban") },
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = CyberEmerald,
                        unfocusedBorderColor = CarbonBorder,
                        focusedLabelColor = CyberEmerald,
                        unfocusedLabelColor = TextSecondary,
                        focusedTextColor = TextPrimary,
                        unfocusedTextColor = TextPrimary
                    ),
                    modifier = Modifier
                        .weight(1f)
                        .testTag("ctf_input_${mission.id}")
                )
                Spacer(modifier = Modifier.width(8.dp))
                Button(
                    onClick = { onSubmit(answer) },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = CyberEmerald,
                        contentColor = ObsidianVoid
                    ),
                    modifier = Modifier
                        .height(52.dp)
                        .testTag("ctf_submit_${mission.id}")
                ) {
                    Text("Cek", fontWeight = FontWeight.Bold)
                }
            }
            TextButton(onClick = { showHint = !showHint }) {
                Icon(
                    imageVector = if (showHint) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore,
                    contentDescription = null,
                    tint = CyberCyan,
                    modifier = Modifier.size(16.dp)
                )
                Spacer(modifier = Modifier.width(4.dp))
                Text(if (showHint) "Tutup Petunjuk" else "Lihat Petunjuk", color = CyberCyan)
            }
            AnimatedVisibility(visible = showHint) {
                Text(mission.hint, style = MaterialTheme.typography.bodySmall, color = CyberCyan)
            }
        }
    }
}
