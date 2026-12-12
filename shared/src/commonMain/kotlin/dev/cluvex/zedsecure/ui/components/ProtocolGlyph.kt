package dev.cluvex.zedsecure.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import dev.cluvex.zedsecure.domain.config.VpnProfile

/**
 * 3.8.27-beta.2: one small monochrome line mark per protocol family, drawn in the
 * text color so it follows every theme. Each shape hints at what the protocol does
 * (a mask for Reality, a shield for Trojan, a prompt for SSH, a wave for WireGuard)
 * instead of a generic icon or an emoji.
 */
enum class ProtocolMark { Reality, Vless, Vmess, Trojan, Shadowsocks, Grpc, WireGuard, Gaming, Ikev2, Ssh, Foxy, Sstp, Quic, Other }

object ProtocolMarks {
    fun of(profile: VpnProfile): ProtocolMark {
        if (profile.isFoxy) return ProtocolMark.Foxy
        val label = dev.cluvex.zedsecure.data.net.RdxNames.protocolPart(profile.name).lowercase()
        return fromLabel(label) ?: fromLabel(profile.protocol.lowercase()) ?: when {
            profile.isIkev2 -> ProtocolMark.Ikev2
            profile.isSsh -> ProtocolMark.Ssh
            profile.isSstp -> ProtocolMark.Sstp
            profile.isRdxWg -> ProtocolMark.WireGuard
            else -> ProtocolMark.Other
        }
    }

    fun fromLabel(label: String): ProtocolMark? = when {
        label.startsWith("gaming") -> ProtocolMark.Gaming
        label.startsWith("reality") -> ProtocolMark.Reality
        label.startsWith("vless") -> ProtocolMark.Vless
        label.startsWith("vmess") -> ProtocolMark.Vmess
        label.startsWith("trojan") -> ProtocolMark.Trojan
        label.startsWith("shadowsocks") || label == "ss" -> ProtocolMark.Shadowsocks
        label.startsWith("grpc") -> ProtocolMark.Grpc
        label == "wg" || label.startsWith("wireguard") || label.startsWith("amnezia") -> ProtocolMark.WireGuard
        label.startsWith("ikev2") -> ProtocolMark.Ikev2
        label.startsWith("ssh") -> ProtocolMark.Ssh
        label.startsWith("sstp") -> ProtocolMark.Sstp
        label.startsWith("hysteria") || label.startsWith("tuic") || label.startsWith("masque") -> ProtocolMark.Quic
        label.startsWith("firefox") || label.startsWith("foxy") -> ProtocolMark.Foxy
        else -> null
    }
}

@Composable
fun ProtocolGlyph(mark: ProtocolMark, color: Color, modifier: Modifier = Modifier, size: Dp = 16.dp) {
    Canvas(modifier.size(size)) {
        val w = this.size.minDimension
        val stroke = Stroke(width = w * 0.11f, cap = StrokeCap.Round, join = StrokeJoin.Round)
        drawMark(mark, color, w, stroke)
    }
}

private fun DrawScope.drawMark(mark: ProtocolMark, color: Color, w: Float, stroke: Stroke) {
    fun p(x: Float, y: Float) = Offset(x * w, y * w)
    fun path(vararg pts: Pair<Float, Float>, close: Boolean = false) = Path().apply {
        pts.forEachIndexed { i, (x, y) -> if (i == 0) moveTo(x * w, y * w) else lineTo(x * w, y * w) }
        if (close) close()
    }
    when (mark) {
        // Reality: a diamond with a hidden core (it borrows another site's face).
        ProtocolMark.Reality -> {
            drawPath(path(0.5f to 0.08f, 0.92f to 0.5f, 0.5f to 0.92f, 0.08f to 0.5f, close = true), color, style = stroke)
            drawCircle(color, w * 0.09f, p(0.5f, 0.5f))
        }
        // VLESS: a light double chevron (minimal, fast).
        ProtocolMark.Vless -> {
            drawPath(path(0.2f to 0.22f, 0.48f to 0.5f, 0.2f to 0.78f), color, style = stroke)
            drawPath(path(0.52f to 0.22f, 0.8f to 0.5f, 0.52f to 0.78f), color, style = stroke)
        }
        // VMess: a hexagon cell.
        ProtocolMark.Vmess -> drawPath(
            path(0.5f to 0.08f, 0.87f to 0.29f, 0.87f to 0.71f, 0.5f to 0.92f, 0.13f to 0.71f, 0.13f to 0.29f, close = true),
            color, style = stroke,
        )
        // Trojan: a shield.
        ProtocolMark.Trojan -> drawPath(
            Path().apply {
                moveTo(0.5f * w, 0.08f * w)
                lineTo(0.86f * w, 0.22f * w)
                lineTo(0.86f * w, 0.5f * w)
                quadraticTo(0.86f * w, 0.8f * w, 0.5f * w, 0.93f * w)
                quadraticTo(0.14f * w, 0.8f * w, 0.14f * w, 0.5f * w)
                lineTo(0.14f * w, 0.22f * w)
                close()
            },
            color, style = stroke,
        )
        // Shadowsocks: two overlapping rings (a shadow behind the real one).
        ProtocolMark.Shadowsocks -> {
            drawCircle(color.copy(alpha = color.alpha * 0.45f), w * 0.28f, p(0.38f, 0.5f), style = stroke)
            drawCircle(color, w * 0.28f, p(0.62f, 0.5f), style = stroke)
        }
        // gRPC: three linked nodes.
        ProtocolMark.Grpc -> {
            drawLine(color, p(0.18f, 0.5f), p(0.82f, 0.5f), stroke.width, StrokeCap.Round)
            listOf(0.18f, 0.5f, 0.82f).forEach { drawCircle(color, w * 0.11f, p(it, 0.5f)) }
        }
        // WireGuard: a sine wave.
        ProtocolMark.WireGuard -> drawPath(
            Path().apply {
                moveTo(0.08f * w, 0.5f * w)
                cubicTo(0.22f * w, 0.12f * w, 0.36f * w, 0.12f * w, 0.5f * w, 0.5f * w)
                cubicTo(0.64f * w, 0.88f * w, 0.78f * w, 0.88f * w, 0.92f * w, 0.5f * w)
            },
            color, style = stroke,
        )
        // Gaming: the wave with a sharp pulse (low latency).
        ProtocolMark.Gaming -> drawPath(
            path(0.06f to 0.55f, 0.3f to 0.55f, 0.42f to 0.18f, 0.58f to 0.86f, 0.7f to 0.55f, 0.94f to 0.55f),
            color, style = stroke,
        )
        // IKEv2: a key (the system's own keyed IPsec).
        ProtocolMark.Ikev2 -> {
            drawCircle(color, w * 0.19f, p(0.3f, 0.5f), style = stroke)
            drawLine(color, p(0.49f, 0.5f), p(0.9f, 0.5f), stroke.width, StrokeCap.Round)
            drawLine(color, p(0.78f, 0.5f), p(0.78f, 0.68f), stroke.width, StrokeCap.Round)
        }
        // SSH: a shell prompt.
        ProtocolMark.Ssh -> {
            drawPath(path(0.14f to 0.26f, 0.42f to 0.5f, 0.14f to 0.74f), color, style = stroke)
            drawLine(color, p(0.52f, 0.76f), p(0.86f, 0.76f), stroke.width, StrokeCap.Round)
        }
        // Foxy: a pointed ear triangle.
        ProtocolMark.Foxy -> drawPath(path(0.5f to 0.12f, 0.88f to 0.84f, 0.12f to 0.84f, close = true), color, style = stroke)
        // SSTP: a rounded tunnel arch.
        ProtocolMark.Sstp -> drawPath(
            Path().apply {
                moveTo(0.16f * w, 0.86f * w)
                lineTo(0.16f * w, 0.5f * w)
                arcTo(androidx.compose.ui.geometry.Rect(Offset(0.16f * w, 0.16f * w), Size(0.68f * w, 0.68f * w)), 180f, 180f, false)
                lineTo(0.84f * w, 0.86f * w)
            },
            color, style = stroke,
        )
        // QUIC family (Hysteria2, TUIC, MASQUE): concentric arcs.
        ProtocolMark.Quic -> {
            drawArc(color, 200f, 140f, false, p(0.1f, 0.18f), Size(0.8f * w, 0.8f * w), style = stroke)
            drawArc(color, 200f, 140f, false, p(0.3f, 0.4f), Size(0.4f * w, 0.4f * w), style = stroke)
            drawCircle(color, w * 0.08f, p(0.5f, 0.78f))
        }
        ProtocolMark.Other -> drawCircle(color, w * 0.3f, p(0.5f, 0.5f), style = stroke)
    }
}
