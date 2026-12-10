package com.example.ui.screens

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Password
import androidx.compose.material.icons.filled.Transform
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.model.HashOutput
import com.example.domain.model.JwtAuditResult
import com.example.domain.model.PasswordAuditResult
import com.example.ui.components.CopyableMonoBlock
import com.example.ui.components.CyberCard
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
import com.example.ui.viewmodel.CodecMode
import com.example.ui.viewmodel.CryptoSubTab

@Composable
fun CryptoScreen(
    activeSubTab: CryptoSubTab,
    jwtInput: String,
    jwtAudit: JwtAuditResult?,
    hashInput: String,
    hmacSecret: String,
    hashOutput: HashOutput,
    passwordInput: String,
    passwordAudit: PasswordAuditResult,
    codecMode: CodecMode,
    codecInput: String,
    codecOutput: String,
    onSelectSubTab: (CryptoSubTab) -> Unit,
    onJwtChanged: (String) -> Unit,
    onHashInputsChanged: (String, String) -> Unit,
    onPasswordChanged: (String) -> Unit,
    onGeneratePassword: () -> Unit,
    onSelectCodecMode: (CodecMode) -> Unit,
    onCodecInputChanged: (String) -> Unit,
    onEncodeCodec: () -> Unit,
    onDecodeCodec: () -> Unit,
    onCopied: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                SubTabChip(
                    label = stringResource(R.string.crypto_jwt_tab),
                    icon = Icons.Filled.Key,
                    selected = activeSubTab == CryptoSubTab.JWT,
                    tag = "subtab_jwt",
                    onClick = { onSelectSubTab(CryptoSubTab.JWT) }
                )
                SubTabChip(
                    label = stringResource(R.string.crypto_hash_tab),
                    icon = Icons.Filled.Lock,
                    selected = activeSubTab == CryptoSubTab.HASH,
                    tag = "subtab_hash",
                    onClick = { onSelectSubTab(CryptoSubTab.HASH) }
                )
                SubTabChip(
                    label = stringResource(R.string.crypto_pass_tab),
                    icon = Icons.Filled.Password,
                    selected = activeSubTab == CryptoSubTab.ENTROPY,
                    tag = "subtab_entropy",
                    onClick = { onSelectSubTab(CryptoSubTab.ENTROPY) }
                )
                SubTabChip(
                    label = stringResource(R.string.crypto_codec_tab),
                    icon = Icons.Filled.Transform,
                    selected = activeSubTab == CryptoSubTab.CODEC,
                    tag = "subtab_codec",
                    onClick = { onSelectSubTab(CryptoSubTab.CODEC) }
                )
            }
        }

        when (activeSubTab) {
            CryptoSubTab.JWT -> {
                item {
                    CyberCard(highlightColor = CyberEmerald.copy(alpha = 0.45f)) {
                        Text(
                            text = "JWT Security & Claim Auditor",
                            style = MaterialTheme.typography.titleMedium,
                            color = TextPrimary
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = "Mendekode Header/Payload Base64URL secara lokal dan mendeteksi kerentanan alg=none, klaim exp hilang, atau data sensitif.",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextSecondary
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = jwtInput,
                            onValueChange = onJwtChanged,
                            label = { Text("Tempel Token JWT") },
                            minLines = 3,
                            maxLines = 5,
                            colors = cryptoFieldColors(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("jwt_input_field")
                        )
                    }
                }
                jwtAudit?.let { audit ->
                    item {
                        StaggeredCyberReveal(index = 0) {
                            CyberCard {
                            Text(
                                text = "Temuan Keamanan Token (${audit.algorithm})",
                                style = MaterialTheme.typography.titleSmall,
                                color = TextPrimary
                            )
                            Spacer(modifier = Modifier.height(8.dp))
                            audit.findings.forEach { finding ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 4.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = finding.title,
                                        style = MaterialTheme.typography.titleSmall,
                                        color = TextPrimary,
                                        modifier = Modifier.weight(1f)
                                    )
                                    SeverityBadge(finding.severity)
                                }
                                Text(
                                    text = finding.detail,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = TextSecondary
                                )
                                Spacer(modifier = Modifier.height(6.dp))
                            }
                        }
                        }
                    }
                    if (audit.validStructure) {
                        item {
                            CopyableMonoBlock("JWT Header", audit.headerJson, onCopied)
                        }
                        item {
                            CopyableMonoBlock("JWT Payload", audit.payloadJson, onCopied)
                        }
                    }
                }
            }

            CryptoSubTab.HASH -> {
                item {
                    CyberCard(highlightColor = CyberCyan.copy(alpha = 0.45f)) {
                        Text(
                            text = "Generator Hash Kriptografi & HMAC-SHA256",
                            style = MaterialTheme.typography.titleMedium,
                            color = TextPrimary
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = hashInput,
                            onValueChange = { onHashInputsChanged(it, hmacSecret) },
                            label = { Text("Payload / Teks Masukan") },
                            minLines = 2,
                            colors = cryptoFieldColors(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("hash_payload_input")
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = hmacSecret,
                            onValueChange = { onHashInputsChanged(hashInput, it) },
                            label = { Text("Secret Key HMAC-SHA256 (opsional)") },
                            singleLine = true,
                            colors = cryptoFieldColors(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("hmac_secret_input")
                        )
                    }
                }
                item {
                    StaggeredCyberReveal(index = 0) {
                        CyberCard {
                            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                                CopyableMonoBlock("SHA-256", hashOutput.sha256, onCopied)
                                CopyableMonoBlock("SHA-512", hashOutput.sha512, onCopied)
                                hashOutput.hmacSha256?.let { hmac ->
                                    CopyableMonoBlock("HMAC-SHA256", hmac, onCopied)
                                }
                                CopyableMonoBlock("SHA-1 (Legacy)", hashOutput.sha1, onCopied)
                                CopyableMonoBlock("MD5 (Legacy)", hashOutput.md5, onCopied)
                            }
                        }
                    }
                }
            }

            CryptoSubTab.ENTROPY -> {
                item {
                    CyberCard(highlightColor = CyberEmerald.copy(alpha = 0.45f)) {
                        Text(
                            text = "Audit Entropi Sandi & CSPRNG Generator",
                            style = MaterialTheme.typography.titleMedium,
                            color = TextPrimary
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = passwordInput,
                            onValueChange = onPasswordChanged,
                            label = { Text("Kata Sandi / Secret API") },
                            singleLine = true,
                            colors = cryptoFieldColors(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("password_entropy_input")
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        Button(
                            onClick = onGeneratePassword,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = CyberEmerald,
                                contentColor = ObsidianVoid
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(48.dp)
                                .testTag("generate_secure_token_button")
                        ) {
                            Icon(Icons.Filled.AutoFixHigh, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.width(8.dp))
                            Text("Buat Token 24-Char SecureRandom", fontWeight = FontWeight.Bold)
                        }
                    }
                }
                item {
                    val progress = (passwordAudit.entropyBits / 128.0).toFloat().coerceIn(0f, 1f)
                    val meterColor = when {
                        passwordAudit.entropyBits >= 80 -> CyberEmerald
                        passwordAudit.entropyBits >= 50 -> SeverityMedium
                        else -> SeverityCritical
                    }
                    CyberCard {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = passwordAudit.strengthLabel,
                                style = MaterialTheme.typography.titleMedium,
                                color = meterColor
                            )
                            Text(
                                text = "${"%.1f".format(passwordAudit.entropyBits)} bits",
                                style = MaterialTheme.typography.labelMedium,
                                color = CyberCyan
                            )
                        }
                        Spacer(modifier = Modifier.height(8.dp))
                        LinearProgressIndicator(
                            progress = { progress },
                            color = meterColor,
                            trackColor = CarbonElevated,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(8.dp)
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        Text(
                            text = "Estimasi ketahanan brute-force (10B tebakan/dtk): ${passwordAudit.crackTimeEstimate}",
                            style = MaterialTheme.typography.bodySmall,
                            color = TextPrimary
                        )
                        Text(
                            text = "Panjang: ${passwordAudit.length} • Pool Karakter: ${passwordAudit.charsetSize}",
                            style = MaterialTheme.typography.labelSmall,
                            color = TextMuted
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        passwordAudit.recommendations.forEach { rec ->
                            Text(
                                text = "• $rec",
                                style = MaterialTheme.typography.bodySmall,
                                color = TextSecondary
                            )
                        }
                    }
                }
            }

            CryptoSubTab.CODEC -> {
                item {
                    CyberCard(highlightColor = CyberCyan.copy(alpha = 0.45f)) {
                        Text(
                            text = "Security Payload Encoder / Decoder",
                            style = MaterialTheme.typography.titleMedium,
                            color = TextPrimary
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            CodecMode.entries.forEach { mode ->
                                FilterChip(
                                    selected = codecMode == mode,
                                    onClick = { onSelectCodecMode(mode) },
                                    label = { Text(mode.name, style = MaterialTheme.typography.labelSmall) },
                                    colors = FilterChipDefaults.filterChipColors(
                                        selectedContainerColor = CyberCyan.copy(alpha = 0.2f),
                                        selectedLabelColor = CyberCyan
                                    ),
                                    modifier = Modifier.testTag("codec_mode_${mode.name.lowercase()}")
                                )
                            }
                        }
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedTextField(
                            value = codecInput,
                            onValueChange = onCodecInputChanged,
                            label = { Text("Input Teks / Payload") },
                            minLines = 2,
                            colors = cryptoFieldColors(),
                            modifier = Modifier
                                .fillMaxWidth()
                                .testTag("codec_input_field")
                        )
                        Spacer(modifier = Modifier.height(10.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Button(
                                onClick = onEncodeCodec,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = CyberCyan,
                                    contentColor = ObsidianVoid
                                ),
                                modifier = Modifier
                                    .weight(1f)
                                    .height(48.dp)
                                    .testTag("codec_encode_button")
                            ) {
                                Text("Encode", fontWeight = FontWeight.Bold)
                            }
                            OutlinedButton(
                                onClick = onDecodeCodec,
                                modifier = Modifier
                                    .weight(1f)
                                    .height(48.dp)
                                    .testTag("codec_decode_button")
                            ) {
                                Text("Decode")
                            }
                        }
                        Spacer(modifier = Modifier.height(12.dp))
                        CopyableMonoBlock("Output (${codecMode.name})", codecOutput, onCopied)
                    }
                }
            }
        }
    }
}

@Composable
private fun SubTabChip(
    label: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    selected: Boolean,
    tag: String,
    onClick: () -> Unit
) {
    FilterChip(
        selected = selected,
        onClick = onClick,
        leadingIcon = {
            Icon(icon, contentDescription = null, modifier = Modifier.size(16.dp))
        },
        label = { Text(label) },
        colors = FilterChipDefaults.filterChipColors(
            selectedContainerColor = CyberEmerald.copy(alpha = 0.2f),
            selectedLabelColor = CyberEmerald,
            selectedLeadingIconColor = CyberEmerald,
            containerColor = CarbonElevated,
            labelColor = TextSecondary
        ),
        modifier = Modifier.testTag(tag)
    )
}

@Composable
private fun cryptoFieldColors() = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = CyberEmerald,
    unfocusedBorderColor = CarbonBorder,
    focusedLabelColor = CyberEmerald,
    unfocusedLabelColor = TextSecondary,
    focusedTextColor = TextPrimary,
    unfocusedTextColor = TextPrimary
)
