package com.example.ui.components

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.example.ui.theme.CarbonBorder
import com.example.ui.theme.CyberCyan
import com.example.ui.theme.CyberEmerald
import com.example.ui.theme.ObsidianVoid
import com.example.ui.theme.SeverityCritical
import com.example.ui.theme.SeverityMedium
import com.example.ui.theme.TextMuted
import com.example.ui.theme.TextPrimary
import kotlinx.coroutines.delay
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin

@Composable
fun CyberMatrixGridBackground(modifier: Modifier = Modifier) {
    val transition = rememberInfiniteTransition(label = "cyber_grid")
    val scanY by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 6500, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "scanline_y"
    )
    val gridDrift by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 9000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "grid_drift"
    )

    Canvas(modifier = modifier.fillMaxSize()) {
        val spacing = 36.dp.toPx()
        val offsetY = gridDrift * spacing
        val lineColor = CyberCyan.copy(alpha = 0.085f)
        val nodeColor = CyberEmerald.copy(alpha = 0.14f)

        var x = 0f
        while (x <= size.width) {
            drawLine(
                color = lineColor,
                start = Offset(x, 0f),
                end = Offset(x, size.height),
                strokeWidth = 1.dp.toPx()
            )
            x += spacing
        }

        var y = -spacing + offsetY
        while (y <= size.height + spacing) {
            drawLine(
                color = lineColor,
                start = Offset(0f, y),
                end = Offset(size.width, y),
                strokeWidth = 1.dp.toPx()
            )
            var nx = 0f
            while (nx <= size.width) {
                drawCircle(
                    color = nodeColor,
                    radius = 1.3.dp.toPx(),
                    center = Offset(nx, y)
                )
                nx += spacing * 2f
            }
            y += spacing
        }

        // Moving tactical scanline beam
        val beamCenter = scanY * size.height
        val beamHeight = 150.dp.toPx()
        drawRect(
            brush = Brush.verticalGradient(
                colors = listOf(
                    Color.Transparent,
                    CyberEmerald.copy(alpha = 0.11f),
                    Color.Transparent
                ),
                startY = beamCenter - beamHeight / 2f,
                endY = beamCenter + beamHeight / 2f
            ),
            topLeft = Offset(0f, (beamCenter - beamHeight / 2f).coerceAtLeast(0f)),
            size = androidx.compose.ui.geometry.Size(size.width, beamHeight)
        )
    }
}

@Composable
fun TacticalRadarSweep(
    title: String,
    subtitle: String,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "radar_sweep")
    val angleDeg by transition.animateFloat(
        initialValue = 0f,
        targetValue = 360f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 1900, easing = LinearEasing),
            repeatMode = RepeatMode.Restart
        ),
        label = "radar_angle"
    )
    val pulse by transition.animateFloat(
        initialValue = 0.35f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 950, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "radar_pulse"
    )

    CyberCard(
        modifier = modifier,
        highlightColor = CyberEmerald.copy(alpha = 0.65f)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Canvas(modifier = Modifier.size(88.dp)) {
                val center = Offset(size.width / 2f, size.height / 2f)
                val maxR = size.minDimension / 2f * 0.9f

                // Concentric rings
                listOf(0.35f, 0.68f, 1.0f).forEach { f ->
                    drawCircle(
                        color = CyberEmerald.copy(alpha = 0.28f),
                        radius = maxR * f,
                        center = center,
                        style = Stroke(width = 1.dp.toPx())
                    )
                }
                // Crosshairs
                drawLine(CyberCyan.copy(alpha = 0.25f), Offset(center.x - maxR, center.y), Offset(center.x + maxR, center.y))
                drawLine(CyberCyan.copy(alpha = 0.25f), Offset(center.x, center.y - maxR), Offset(center.x, center.y + maxR))

                // Rotating sweep sector
                drawArc(
                    brush = Brush.sweepGradient(
                        0f to Color.Transparent,
                        0.78f to CyberEmerald.copy(alpha = 0.05f),
                        1f to CyberEmerald.copy(alpha = 0.55f),
                        center = center
                    ),
                    startAngle = angleDeg - 65f,
                    sweepAngle = 65f,
                    useCenter = true,
                    topLeft = Offset(center.x - maxR, center.y - maxR),
                    size = androidx.compose.ui.geometry.Size(maxR * 2, maxR * 2)
                )

                val rad = angleDeg * (PI / 180.0)
                val edge = Offset(
                    x = center.x + (maxR * cos(rad)).toFloat(),
                    y = center.y + (maxR * sin(rad)).toFloat()
                )
                drawLine(CyberEmerald, center, edge, strokeWidth = 2.dp.toPx())
                drawCircle(CyberCyan.copy(alpha = pulse), radius = 3.5.dp.toPx(), center = Offset(center.x + maxR * 0.45f, center.y - maxR * 0.35f))
                drawCircle(CyberEmerald, radius = 3.dp.toPx(), center = center)
            }

            Spacer(modifier = Modifier.width(14.dp))
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    PulsingTelemetryDot(color = CyberEmerald)
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "ACTIVE TELEMETRY",
                        style = MaterialTheme.typography.labelSmall,
                        color = CyberEmerald,
                        fontWeight = FontWeight.Bold
                    )
                }
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = title,
                    style = MaterialTheme.typography.titleSmall,
                    color = TextPrimary
                )
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = TextMuted
                )
            }
        }
    }
}

@Composable
fun PulsingTelemetryDot(
    color: Color,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "dot_pulse")
    val alpha by transition.animateFloat(
        initialValue = 0.3f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 750, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "dot_alpha"
    )
    Box(
        modifier = modifier
            .size(8.dp)
            .clip(CircleShape)
            .background(color.copy(alpha = alpha))
    )
}

@Composable
fun LiveTelemetryTerminal(
    logs: List<String>,
    isScanning: Boolean,
    modifier: Modifier = Modifier
) {
    val transition = rememberInfiniteTransition(label = "cursor_blink")
    val cursorAlpha by transition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 500, easing = LinearEasing),
            repeatMode = RepeatMode.Reverse
        ),
        label = "cursor_alpha"
    )

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(MaterialTheme.shapes.medium)
            .background(ObsidianVoid.copy(alpha = 0.94f))
            .border(1.dp, CarbonBorder.copy(alpha = 0.85f), MaterialTheme.shapes.medium)
            .padding(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                PulsingTelemetryDot(color = if (isScanning) CyberEmerald else CyberCyan)
                Spacer(modifier = Modifier.width(7.dp))
                Text(
                    text = "QWER // LIVE TELEMETRY STREAM",
                    style = MaterialTheme.typography.labelSmall,
                    color = CyberCyan,
                    fontWeight = FontWeight.Bold
                )
            }
            Text(
                text = if (isScanning) "RUNNING" else "READY",
                style = MaterialTheme.typography.labelSmall,
                color = if (isScanning) CyberEmerald else TextMuted
            )
        }
        Spacer(modifier = Modifier.height(8.dp))
        val visibleLogs = logs.takeLast(6)
        visibleLogs.forEachIndexed { idx, line ->
            val lineColor = when {
                line.contains("ERR") || line.contains("FAIL") -> SeverityCritical
                line.contains("WARN") || line.contains("REVOKED") -> SeverityMedium
                line.contains("COMPLETE") || line.contains("VERIFIED") || line.contains("DONE") -> CyberEmerald
                else -> TextPrimary.copy(alpha = 0.88f)
            }
            val isLast = idx == visibleLogs.lastIndex
            Text(
                text = if (isLast && isScanning) "$line █" else line,
                style = MaterialTheme.typography.labelSmall,
                color = lineColor,
                modifier = Modifier.padding(vertical = 1.5.dp)
            )
        }
        if (visibleLogs.isEmpty()) {
            Text(
                text = "> Initializing telemetry pipeline" + if (cursorAlpha > 0.5f) " █" else "",
                style = MaterialTheme.typography.labelSmall,
                color = CyberEmerald
            )
        }
    }
}

@Composable
fun StaggeredCyberReveal(
    index: Int,
    content: @Composable () -> Unit
) {
    var visible by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        delay((index.coerceAtMost(8) * 55L))
        visible = true
    }
    AnimatedVisibility(
        visible = visible,
        enter = fadeIn(animationSpec = tween(260)) + slideInVertically(
            animationSpec = spring(dampingRatio = 0.82f, stiffness = 360f),
            initialOffsetY = { it / 5 }
        )
    ) {
        content()
    }
}
