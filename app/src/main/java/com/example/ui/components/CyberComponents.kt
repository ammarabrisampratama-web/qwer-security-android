package com.example.ui.components

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.GppGood
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.model.ScoreMatrix
import com.example.domain.model.Severity
import com.example.ui.theme.CarbonBorder
import com.example.ui.theme.CarbonElevated
import com.example.ui.theme.CarbonSurface
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.ObsidianVoid
import com.example.ui.theme.SeverityCritical
import com.example.ui.theme.SeverityHigh
import com.example.ui.theme.SeverityLow
import com.example.ui.theme.SeverityMedium
import com.example.ui.theme.SeverityPass
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import com.example.ui.theme.TextSecondary
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

@Composable
fun CyberCard(
    modifier: Modifier = Modifier,
    highlightColor: Color = CarbonBorder,
    content: @Composable ColumnScope.() -> Unit
) {
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = MaterialTheme.shapes.medium,
        color = CarbonSurface,
        border = BorderStroke(1.dp, highlightColor.copy(alpha = 0.65f)),
        tonalElevation = 2.dp
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            content = content
        )
    }
}

@Composable
fun SeverityBadge(severity: Severity, modifier: Modifier = Modifier) {
    val color = severityColor(severity)
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(6.dp))
            .background(color.copy(alpha = 0.16f))
            .border(1.dp, color.copy(alpha = 0.45f), RoundedCornerShape(6.dp))
            .padding(horizontal = 8.dp, vertical = 3.dp)
    ) {
        Text(
            text = severity.label,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            fontWeight = FontWeight.Bold
        )
    }
}

fun severityColor(severity: Severity): Color = when (severity) {
    Severity.CRITICAL -> SeverityCritical
    Severity.HIGH -> SeverityHigh
    Severity.MEDIUM -> SeverityMedium
    Severity.LOW -> SeverityLow
    Severity.PASS -> SeverityPass
}

@Composable
fun SecurityScoreRing(
    score: Int,
    grade: String,
    modifier: Modifier = Modifier
) {
    val animatedProgress by animateFloatAsState(
        targetValue = (score / 100f).coerceIn(0f, 1f),
        animationSpec = tween(durationMillis = 900),
        label = "score_ring"
    )
    val accent = when {
        score >= 85 -> CyberEmerald
        score >= 65 -> SeverityMedium
        else -> SeverityCritical
    }

    Box(
        modifier = modifier.size(112.dp),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.size(112.dp)) {
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(accent.copy(alpha = 0.22f), Color.Transparent),
                    center = center,
                    radius = size.minDimension / 2f
                )
            )
            val strokeWidth = 10.dp.toPx()
            val inset = 4.dp.toPx()
            val arcSize = Size(size.width - strokeWidth - inset * 2, size.height - strokeWidth - inset * 2)
            val topLeft = Offset(strokeWidth / 2f + inset, strokeWidth / 2f + inset)

            drawArc(
                color = CarbonElevated,
                startAngle = 135f,
                sweepAngle = 270f,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = Stroke(width = strokeWidth, cap = StrokeCap.Round)
            )
            drawArc(
                brush = Brush.sweepGradient(listOf(accent, CyberCyan, accent)),
                startAngle = 135f,
                sweepAngle = 270f * animatedProgress,
                useCenter = false,
                topLeft = topLeft,
                size = arcSize,
                style = Stroke(width = strokeWidth, cap = StrokeCap.Round)
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = grade,
                style = MaterialTheme.typography.headlineMedium,
                color = accent
            )
            Text(
                text = "$score/100",
                style = MaterialTheme.typography.labelMedium,
                color = TextSecondary
            )
        }
    }
}

@Composable
fun SecurityScoreMatrixView(
    matrix: ScoreMatrix,
    modifier: Modifier = Modifier
) {
    val axes = listOf(
        "TLS" to matrix.tlsScore,
        "Headers" to matrix.headersScore,
        "CORS" to matrix.corsScore,
        "WAF/Stack" to matrix.wafStackScore,
        "Surface" to matrix.surfaceScore
    )

    CyberCard(
        modifier = modifier,
        highlightColor = CyberEmerald.copy(alpha = 0.5f)
    ) {
        Text(
            text = "Matriks Skor Keamanan 5-Dimensi",
            style = MaterialTheme.typography.titleMedium,
            color = TextPrimary
        )
        Spacer(modifier = Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Canvas(
                modifier = Modifier
                    .size(132.dp)
                    .padding(4.dp)
            ) {
                val center = Offset(size.width / 2f, size.height / 2f)
                val maxRadius = size.minDimension / 2f * 0.86f
                val count = axes.size

                drawCircle(
                    brush = Brush.radialGradient(
                        colors = listOf(CyberEmerald.copy(alpha = 0.16f), Color.Transparent),
                        center = center,
                        radius = maxRadius * 1.15f
                    )
                )

                // Web rings
                listOf(0.33f, 0.66f, 1.0f).forEach { factor ->
                    val ringPath = Path()
                    for (i in 0 until count) {
                        val angle = (-PI / 2.0) + (2.0 * PI * i / count)
                        val pt = Offset(
                            x = center.x + (maxRadius * factor * cos(angle)).toFloat(),
                            y = center.y + (maxRadius * factor * sin(angle)).toFloat()
                        )
                        if (i == 0) ringPath.moveTo(pt.x, pt.y) else ringPath.lineTo(pt.x, pt.y)
                    }
                    ringPath.close()
                    drawPath(ringPath, color = CarbonBorder.copy(alpha = 0.7f), style = Stroke(width = 1.dp.toPx()))
                }

                // Spokes
                for (i in 0 until count) {
                    val angle = (-PI / 2.0) + (2.0 * PI * i / count)
                    val end = Offset(
                        x = center.x + (maxRadius * cos(angle)).toFloat(),
                        y = center.y + (maxRadius * sin(angle)).toFloat()
                    )
                    drawLine(CarbonBorder.copy(alpha = 0.6f), center, end, strokeWidth = 1.dp.toPx())
                }

                // Filled score polygon
                val scorePath = Path()
                val vertices = axes.mapIndexed { i, (_, value) ->
                    val ratio = (value / 100f).coerceIn(0.12f, 1f)
                    val angle = (-PI / 2.0) + (2.0 * PI * i / count)
                    Offset(
                        x = center.x + (maxRadius * ratio * cos(angle)).toFloat(),
                        y = center.y + (maxRadius * ratio * sin(angle)).toFloat()
                    )
                }
                vertices.forEachIndexed { idx, pt ->
                    if (idx == 0) scorePath.moveTo(pt.x, pt.y) else scorePath.lineTo(pt.x, pt.y)
                }
                scorePath.close()

                drawPath(
                    path = scorePath,
                    brush = Brush.radialGradient(
                        colors = listOf(CyberEmerald.copy(alpha = 0.45f), CyberCyan.copy(alpha = 0.22f)),
                        center = center,
                        radius = maxRadius
                    )
                )
                drawPath(
                    path = scorePath,
                    color = CyberEmerald,
                    style = Stroke(width = 2.dp.toPx())
                )
                vertices.forEach { pt ->
                    drawCircle(color = CyberCyan, radius = 3.5.dp.toPx(), center = pt)
                }
            }

            Spacer(modifier = Modifier.width(12.dp))
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                axes.forEach { (label, value) ->
                    val barColor = when {
                        value >= 85 -> CyberEmerald
                        value >= 65 -> SeverityMedium
                        else -> SeverityCritical
                    }
                    Column {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(label, style = MaterialTheme.typography.labelSmall, color = TextSecondary)
                            Text("$value", style = MaterialTheme.typography.labelSmall, color = barColor, fontWeight = FontWeight.Bold)
                        }
                        Spacer(modifier = Modifier.height(3.dp))
                        LinearProgressIndicator(
                            progress = { (value / 100f).coerceIn(0f, 1f) },
                            color = barColor,
                            trackColor = CarbonElevated,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(5.dp)
                                .clip(RoundedCornerShape(3.dp))
                        )
                    }
                }
            }
        }
    }
}

@Composable
fun ScoreTrendChart(
    points: List<Pair<String, Int>>,
    modifier: Modifier = Modifier
) {
    if (points.size < 2) return
    CyberCard(
        modifier = modifier,
        highlightColor = CyberCyan.copy(alpha = 0.45f)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Tren Skor Keamanan Historis",
                style = MaterialTheme.typography.titleSmall,
                color = TextPrimary
            )
            val delta = points.last().second - points.first().second
            val deltaText = if (delta >= 0) "+$delta pts" else "$delta pts"
            val deltaColor = if (delta >= 0) CyberEmerald else SeverityCritical
            Text(
                text = deltaText,
                style = MaterialTheme.typography.labelMedium,
                color = deltaColor,
                fontWeight = FontWeight.Bold
            )
        }
        Spacer(modifier = Modifier.height(10.dp))
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(92.dp)
        ) {
            val padX = 10.dp.toPx()
            val padY = 10.dp.toPx()
            val chartW = (size.width - padX * 2).coerceAtLeast(1f)
            val chartH = (size.height - padY * 2).coerceAtLeast(1f)

            // Reference horizontal grid lines (25, 50, 75)
            listOf(0.25f, 0.5f, 0.75f).forEach { yRatio ->
                val y = padY + chartH * yRatio
                drawLine(
                    color = CarbonBorder.copy(alpha = 0.45f),
                    start = Offset(padX, y),
                    end = Offset(size.width - padX, y),
                    strokeWidth = 1.dp.toPx()
                )
            }

            val coords = points.mapIndexed { index, (_, score) ->
                val x = padX + (chartW * index / (points.size - 1).coerceAtLeast(1))
                val y = padY + chartH * (1f - (score / 100f).coerceIn(0f, 1f))
                Offset(x, y)
            }

            val linePath = Path()
            val fillPath = Path()
            coords.forEachIndexed { idx, pt ->
                if (idx == 0) {
                    linePath.moveTo(pt.x, pt.y)
                    fillPath.moveTo(pt.x, size.height - padY)
                    fillPath.lineTo(pt.x, pt.y)
                } else {
                    linePath.lineTo(pt.x, pt.y)
                    fillPath.lineTo(pt.x, pt.y)
                }
            }
            fillPath.lineTo(coords.last().x, size.height - padY)
            fillPath.close()

            drawPath(
                path = fillPath,
                brush = Brush.verticalGradient(
                    colors = listOf(CyberEmerald.copy(alpha = 0.35f), Color.Transparent)
                )
            )
            drawPath(
                path = linePath,
                color = CyberEmerald,
                style = Stroke(width = 2.5.dp.toPx(), cap = StrokeCap.Round)
            )
            coords.forEach { pt ->
                drawCircle(color = ObsidianVoid, radius = 5.dp.toPx(), center = pt)
                drawCircle(color = CyberCyan, radius = 3.2.dp.toPx(), center = pt)
            }
        }
        Spacer(modifier = Modifier.height(6.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = "${points.first().first} (${points.first().second})",
                style = MaterialTheme.typography.labelSmall,
                color = TextMuted
            )
            Text(
                text = "Terbaru: ${points.last().first} (${points.last().second})",
                style = MaterialTheme.typography.labelSmall,
                color = CyberEmerald
            )
        }
    }
}

@Composable
fun CopyableMonoBlock(
    label: String,
    value: String,
    onCopied: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val clipboard = LocalClipboardManager.current
    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.small)
            .background(ObsidianVoid)
            .border(1.dp, CarbonBorder.copy(alpha = 0.6f), MaterialTheme.shapes.small)
            .padding(horizontal = 12.dp, vertical = 10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                color = CyberCyan
            )
            IconButton(
                onClick = {
                    clipboard.setText(AnnotatedString(value))
                    onCopied(label)
                },
                modifier = Modifier
                    .size(32.dp)
                    .testTag("copy_${label.lowercase().replace(" ", "_")}")
            ) {
                Icon(
                    imageVector = Icons.Filled.ContentCopy,
                    contentDescription = "Salin $label",
                    tint = TextSecondary,
                    modifier = Modifier.size(16.dp)
                )
            }
        }
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = value,
            style = MaterialTheme.typography.labelMedium,
            color = TextPrimary,
            maxLines = 4,
            overflow = TextOverflow.Ellipsis
        )
    }
}

@Composable
fun RoeStatusPill(
    isAuthorized: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    val color = if (isAuthorized) CyberEmerald else SeverityMedium
    Row(
        modifier = modifier
            .clip(CircleShape)
            .background(ObsidianVoid.copy(alpha = 0.78f))
            .border(1.dp, color.copy(alpha = 0.65f), CircleShape)
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 8.dp)
            .testTag("roe_status_pill"),
        verticalAlignment = Alignment.CenterVertically
    ) {
        PulsingTelemetryDot(color = color)
        Spacer(modifier = Modifier.width(7.dp))
        Icon(
            imageVector = if (isAuthorized) Icons.Filled.VerifiedUser else Icons.Filled.Shield,
            contentDescription = "Status Otorisasi RoE",
            tint = color,
            modifier = Modifier.size(15.dp)
        )
        Spacer(modifier = Modifier.width(6.dp))
        Text(
            text = stringResource(
                if (isAuthorized) R.string.roe_badge_authorized else R.string.roe_badge_locked
            ),
            style = MaterialTheme.typography.labelSmall,
            color = color,
            fontWeight = FontWeight.Bold
        )
    }
}

@Composable
fun RoeAuthorizationDialog(
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = CarbonSurface,
        titleContentColor = TextPrimary,
        textContentColor = TextSecondary,
        icon = {
            Icon(
                imageVector = Icons.Filled.GppGood,
                contentDescription = "Otorisasi Keamanan Berizin",
                tint = CyberEmerald,
                modifier = Modifier.size(32.dp)
            )
        },
        title = {
            Text(
                text = stringResource(R.string.roe_dialog_title),
                style = MaterialTheme.typography.headlineSmall
            )
        },
        text = {
            Text(
                text = stringResource(R.string.roe_dialog_body),
                style = MaterialTheme.typography.bodyMedium
            )
        },
        confirmButton = {
            Button(
                onClick = onConfirm,
                colors = ButtonDefaults.buttonColors(
                    containerColor = CyberEmerald,
                    contentColor = ObsidianVoid
                ),
                modifier = Modifier.testTag("confirm_roe_button")
            ) {
                Text(stringResource(R.string.roe_confirm_button))
            }
        },
        dismissButton = {
            TextButton(
                onClick = onDismiss,
                modifier = Modifier.testTag("cancel_roe_button")
            ) {
                Text(stringResource(R.string.roe_cancel_button), color = TextSecondary)
            }
        }
    )
}
