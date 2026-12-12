package dev.cluvex.zedsecure.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.Protocol
import dev.cluvex.zedsecure.domain.config.VpnProfile

/**
 * 3.8.27-beta.3: the mark in front of each config says WHICH protocol it is.
 * Protocols that have a real, well-known logo get that logo as a one-colour
 * vector (WireGuard, Firefox for Foxy, Tor, OpenVPN, Cloudflare for WARP);
 * every other protocol gets an outlined badge with its short name ("VL",
 * "RE", "IKE", "SSH"…), which reads instantly. Both are drawn in the text
 * colour, so they follow every theme. Logo paths: Simple Icons (CC0).
 */
enum class ProtocolMark(val badge: String? = null) {
    Reality("RE"), Vless("VL"), Vmess("VM"), Trojan("TR"), Shadowsocks("SS"), Grpc("gRPC"),
    Hysteria("HY2"), Tuic("TUIC"), Masque("MQ"), Ikev2("IKE"), Ssh("SSH"), Sstp("SSTP"),
    OpenConnect("OC"), Psiphon("PSI"), DnsTunnel("DNS"), Socks("S5"), Http("HTTP"),
    Chain("CHN"), Auto("AUTO"), SingBox("SB"), Custom("{ }"), Other("VPN"),
    // Logo marks
    WireGuard, Gaming, Foxy, Tor, OpenVpn, Warp,
}

object ProtocolMarks {
    fun of(profile: VpnProfile): ProtocolMark {
        if (profile.isFoxy || dev.cluvex.zedsecure.domain.config.ProfileCountry.isFastlyMasque(profile.address)) return ProtocolMark.Foxy
        // Our own configs say the protocol in the name: "❖ RDX ❖ Turkey ⟫ Reality".
        // Only names with the ⟫ separator: a free-text name ("vless-germany")
        // must not override what the link itself says.
        if ('⟫' in profile.name) {
            val label = dev.cluvex.zedsecure.data.net.RdxNames.protocolPart(profile.name).trim().lowercase()
            if (label.isNotEmpty()) fromLabel(label)?.let { return it }
        }
        return fromSource(profile) ?: fromProtocol(profile) ?: fromLabel(profile.protocol.lowercase()) ?: ProtocolMark.Other
    }

    private fun fromSource(p: VpnProfile): ProtocolMark? = when (p.source) {
        is ProfileSource.Ikev2 -> ProtocolMark.Ikev2
        is ProfileSource.Ssh -> ProtocolMark.Ssh
        is ProfileSource.Sstp -> ProtocolMark.Sstp
        is ProfileSource.Tor -> ProtocolMark.Tor
        is ProfileSource.Psiphon -> ProtocolMark.Psiphon
        is ProfileSource.DnsTunnel, is ProfileSource.MasterDns -> ProtocolMark.DnsTunnel
        is ProfileSource.OpenConnect -> ProtocolMark.OpenConnect
        is ProfileSource.Aether -> ProtocolMark.Warp
        is ProfileSource.ProxyChain, is ProfileSource.CrossChain -> ProtocolMark.Chain
        is ProfileSource.AutoSelect -> ProtocolMark.Auto
        is ProfileSource.SingBoxConfig -> ProtocolMark.SingBox
        is ProfileSource.RawJson -> ProtocolMark.Custom
        else -> if (p.isRdxWg) ProtocolMark.WireGuard else null
    }

    private fun fromProtocol(p: VpnProfile): ProtocolMark? {
        val proto = runCatching { Protocol.valueOf(p.protocol.uppercase()) }.getOrNull() ?: return null
        val t = p.transportLabel.lowercase()
        return when (proto) {
            Protocol.VLESS, Protocol.TROJAN, Protocol.VMESS -> when {
                "reality" in t -> ProtocolMark.Reality
                proto == Protocol.VLESS -> ProtocolMark.Vless
                proto == Protocol.TROJAN -> ProtocolMark.Trojan
                else -> ProtocolMark.Vmess
            }
            Protocol.SHADOWSOCKS -> ProtocolMark.Shadowsocks
            Protocol.SOCKS -> ProtocolMark.Socks
            Protocol.HTTP -> ProtocolMark.Http
            Protocol.WIREGUARD, Protocol.AMNEZIAWG -> ProtocolMark.WireGuard
            Protocol.HYSTERIA -> ProtocolMark.Hysteria
            Protocol.MASQUE -> if ("warp" in t) ProtocolMark.Warp else ProtocolMark.Masque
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
        label.startsWith("ikev2") || label == "ike" -> ProtocolMark.Ikev2
        label.startsWith("ssh") -> ProtocolMark.Ssh
        label.startsWith("sstp") -> ProtocolMark.Sstp
        label.startsWith("hysteria") || label.startsWith("hy2") -> ProtocolMark.Hysteria
        label.startsWith("tuic") -> ProtocolMark.Tuic
        label.startsWith("warp") -> ProtocolMark.Warp
        label.startsWith("masque") -> ProtocolMark.Masque
        label.startsWith("openvpn") || label == "ovpn" -> ProtocolMark.OpenVpn
        label.startsWith("openconnect") -> ProtocolMark.OpenConnect
        label == "tor" -> ProtocolMark.Tor
        label.startsWith("psiphon") -> ProtocolMark.Psiphon
        label.startsWith("firefox") || label.startsWith("foxy") -> ProtocolMark.Foxy
        label.startsWith("socks") -> ProtocolMark.Socks
        label == "http" -> ProtocolMark.Http
        label == "aether" -> ProtocolMark.Warp
        else -> null
    }
}

/** Logo outlines on a 24×24 grid (Simple Icons, CC0). */
internal object ProtocolLogos {
    const val WIREGUARD = "M23.98 11.645S24.533 0 11.735 0C.418 0 .064 11.17.064 11.17S-1.6 24 11.997 24C25.04 24 23.98 11.645 23.98 11.645zM8.155 7.576c2.4-1.47 5.469-.571 6.618 1.638.218.419.246 1.063.108 1.503-.477 1.516-1.601 2.366-3.145 2.728.455-.39.817-.832.933-1.442a2.112 2.112 0 0 0-.364-1.677 2.14 2.14 0 0 0-2.465-.75c-.95.36-1.47 1.228-1.377 2.294.087.99.839 1.632 2.245 1.876-.21.111-.372.193-.53.281a5.113 5.113 0 0 0-1.644 1.43c-.143.192-.24.208-.458.075-2.827-1.729-3.009-6.067.078-7.956zM6.04 18.258c-.455.116-.895.286-1.359.438.227-1.532 2.021-2.943 3.539-2.782a3.91 3.91 0 0 0-.74 2.072c-.504.093-.98.155-1.44.272zM15.703 3.3c.448.017.898.01 1.347.02a2.324 2.324 0 0 1 .334.047 3.249 3.249 0 0 1-.34.434c-.16.15-.341.296-.573.069-.055-.055-.187-.042-.283-.044-.447-.005-.894-.02-1.34-.003a8.323 8.323 0 0 0-1.154.118c-.072.013-.178.25-.146.338.078.207.191.435.359.567.619.49 1.277.928 1.9 1.413.604.472 1.167.99 1.51 1.7.446.928.46 1.9.267 2.877-.322 1.63-1.147 2.98-2.483 3.962-.538.395-1.205.62-1.821.903-.543.25-1.1.465-1.644.712-.98.446-1.53 1.51-1.369 2.615.149 1.015 1.04 1.862 2.059 2.037 1.223.21 2.486-.586 2.785-1.83.336-1.397-.423-2.646-1.845-3.024l-.256-.066c.38-.17.708-.291 1.012-.458q.793-.437 1.558-.925c.15-.096.231-.096.36.014.977.846 1.56 1.898 1.724 3.187.27 2.135-.74 4.096-2.646 5.101-2.948 1.555-6.557-.215-7.208-3.484-.558-2.8 1.418-5.34 3.797-5.83 1.023-.211 1.958-.637 2.685-1.425.47-.508.697-.944.775-1.141a3.165 3.165 0 0 0 .217-1.158 2.71 2.71 0 0 0-.237-.992c-.248-.566-1.2-1.466-1.435-1.656l-2.24-1.754c-.079-.065-.168-.06-.36-.047-.23.016-.815.048-1.067-.018.204-.155.76-.38 1-.56-.726-.49-1.554-.314-2.315-.46.176-.328 1.046-.831 1.541-.888a7.323 7.323 0 0 0-.135-.822c-.03-.111-.154-.22-.263-.283-.262-.154-.541-.281-.843-.434a1.755 1.755 0 0 1 .906-.28 3.385 3.385 0 0 1 .908.088c.54.123.97.042 1.399-.324-.338-.136-.676-.26-1.003-.407a9.843 9.843 0 0 1-.942-.493c.85.118 1.671.437 2.54.32l.022-.118-2.018-.47c1.203-.11 2.323-.128 3.384.388.299.146.61.266.897.432.14.08.233.24.348.365.09.098.164.23.276.29.424.225.89.234 1.366.223l.01-.16c.479.15 1.017.702 1.017 1.105-.776 0-1.55-.003-2.325.004-.083 0-.165.061-.247.094.078.046.155.128.235.131z M14.703 2.153a.118.118 0 0 0-.016.19.179.179 0 0 0 .246.065c.075-.038.148-.078.238-.125-.072-.062-.13-.114-.19-.163-.106-.087-.193-.032-.278.033z"
    const val FIREFOX = "M8.824 7.287c.008 0 .004 0 0 0zm-2.8-1.4c.006 0 .003 0 0 0zm16.754 2.161c-.505-1.215-1.53-2.528-2.333-2.943.654 1.283 1.033 2.57 1.177 3.53l.002.02c-1.314-3.278-3.544-4.6-5.366-7.477-.091-.147-.184-.292-.273-.446a3.545 3.545 0 01-.13-.24 2.118 2.118 0 01-.172-.46.03.03 0 00-.027-.03.038.038 0 00-.021 0l-.006.001a.037.037 0 00-.01.005L15.624 0c-2.585 1.515-3.657 4.168-3.932 5.856a6.197 6.197 0 00-2.305.587.297.297 0 00-.147.37c.057.162.24.24.396.17a5.622 5.622 0 012.008-.523l.067-.005a5.847 5.847 0 011.957.222l.095.03a5.816 5.816 0 01.616.228c.08.036.16.073.238.112l.107.055a5.835 5.835 0 01.368.211 5.953 5.953 0 012.034 2.104c-.62-.437-1.733-.868-2.803-.681 4.183 2.09 3.06 9.292-2.737 9.02a5.164 5.164 0 01-1.513-.292 4.42 4.42 0 01-.538-.232c-1.42-.735-2.593-2.121-2.74-3.806 0 0 .537-2 3.845-2 .357 0 1.38-.998 1.398-1.287-.005-.095-2.029-.9-2.817-1.677-.422-.416-.622-.616-.8-.767a3.47 3.47 0 00-.301-.227 5.388 5.388 0 01-.032-2.842c-1.195.544-2.124 1.403-2.8 2.163h-.006c-.46-.584-.428-2.51-.402-2.913-.006-.025-.343.176-.389.206-.406.29-.787.616-1.136.974-.397.403-.76.839-1.085 1.303a9.816 9.816 0 00-1.562 3.52c-.003.013-.11.487-.19 1.073-.013.09-.026.181-.037.272a7.8 7.8 0 00-.069.667l-.002.034-.023.387-.001.06C.386 18.795 5.593 24 12.016 24c5.752 0 10.527-4.176 11.463-9.661.02-.149.035-.298.052-.448.232-1.994-.025-4.09-.753-5.844z"
    const val TOR = "M11.9124 17.1581zM17.9817 1.14a8.419 8.419 0 00-4.4695 3.1196A21.4277 21.4277 0 0116.512 0a12.4187 12.4187 0 00-3.9996 4.3595l.64-2.5497a14.6284 14.6284 0 00-1.8998 5.3494l1.1198.48a33.1264 33.1264 0 015.6094-6.4993zm.82 13.0686c-.82-1.5199-2.9197-3.0097-5.1295-4.3896-.51-.3-.61-1.4098-.53-1.8898l-.5099-.24a6.3693 6.3693 0 00.16 2.3898c.24.75.9999 1.5998 1.5198 2.7997a18.158 18.158 0 01.72 2.9197 13.1686 13.1686 0 01-.54 6.1193 4.2595 4.2595 0 01-1.4298 1.9198l-.24.16c4.1595.13 8.829-4.6295 5.9793-9.789zm-5.3995 4.7894a6.6193 6.6193 0 00-.42-1.9997 12.4087 12.4087 0 00-.7498-1.4399 6.2293 6.2293 0 01-.16-2.0698 6.9992 6.9992 0 00.32 1.9398 11.0788 11.0788 0 01.6899 1.2999 8.999 8.999 0 01.5899 2.2697 10.4289 10.4289 0 01-.35 2.9997 5.1094 5.1094 0 01-.4 1 4.8495 4.8495 0 00.7-1.52 12.4187 12.4187 0 00.36-4.4794 11.6087 11.6087 0 00-.46-1.8898c-.44-1.2-1.0699-2.2298-1.1499-2.4698a16.2082 16.2082 0 01-.39-3.3596 14.3084 14.3084 0 00.44 3.1197c.08.24.8 1.3798 1.2999 2.5797a7.4692 7.4692 0 01.48 1.7298 10.7188 10.7188 0 01-.53 5.1594 3.9996 3.9996 0 01-.35.82 3.7196 3.7196 0 00.8-1.41 16.1382 16.1382 0 000-8.109c-.42-1.2799-1.4099-2.3998-1.6499-3.1697a7.6792 7.6792 0 01-.08-2.3897l-2.1497-1c.56 1.44.6599 2.5598.08 2.9998-2.2598 1.8698-5.9994 3.9995-5.9994 7.1092 0 3.3196 1.9998 6.9092 7.0492 7.1792a12.9986 12.9986 0 01-1.6998-.56 3.4496 3.4496 0 01-1.3098-.8998l-.13-.14A9.339 9.339 0 016.233 18.658a2.7097 2.7097 0 01-.08-1.5199 6.6793 6.6793 0 013.2797-3.9995 10.099 10.099 0 00.9999-.61c.4699-.29.7699-1.5298 1.0798-2.5297-.16.77-.34 2.2598-1.0599 2.8197-.29.22-.6099.43-.9299.64-1.2798.8798-2.5397 1.6998-3.1696 3.8095a2.8197 2.8197 0 00.08 1.3799 9.319 9.319 0 001.9498 3.5096s.13.13.13.16a2.9997 2.9997 0 001.9397 1.1499c-.29-.16-.5299-.35-.7399-.48a4.3595 4.3595 0 01-1.9998-3.5996 3.6996 3.6996 0 012.1798-3.3896 3.5796 3.5796 0 001.6798-2.3798 3.1197 3.1197 0 01-1.5898 2.4998 3.9996 3.9996 0 00-2.0998 3.1696 5.6594 5.6594 0 001.8898 3.3996 4.0796 4.0796 0 001.5898.72 2.8897 2.8897 0 01-.4799-.5 4.9995 4.9995 0 01-.45-.9999 2.9997 2.9997 0 01-.27-.9999 3.5996 3.5996 0 01.64-2.3697 2.8397 2.8397 0 00.9-1.3499 2.8697 2.8697 0 01-.72 1.5099 2.9997 2.9997 0 00-.56 2.2397 4.0596 4.0596 0 00.29.93 3.9996 3.9996 0 00.51.9998c.18.21.26.37.5499.48a6.4793 6.4793 0 00.49-2.3498 9.519 9.519 0 000-1.7598c-.13-.7999-.4-1.5998-.4-2.2397.12.5899.43 1.3798.61 2.2097a5.6294 5.6294 0 01.11 1.7298c0 .56-.08 1-.16 1.4899a1.9998 1.9998 0 01-.45.9299 3.2097 3.2097 0 001.1099-1.9998 7.8991 7.8991 0 00.32-2.3598z"
    const val OPENVPN = "M12 .357C5.385.357 0 5.69 0 12.254c0 4.36 2.358 8.153 5.896 10.204l.77-5.076a7.046 7.046 0 01-1.846-4.719c0-3.897 3.18-7.076 7.13-7.076 3.948 0 7.126 3.18 7.126 7.076 0 1.847-.717 3.488-1.846 4.77L18 22.51c3.59-2.05 6-5.899 6-10.258C24 5.69 18.615.357 12 .357zm-.05 8.157a3.786 3.786 0 00-3.796 3.795 3.738 3.738 0 002.461 3.54L9.13 23.643h5.64l-1.435-7.795c1.385-.564 2.41-1.898 2.41-3.54a3.786 3.786 0 00-3.795-3.794z"
    const val CLOUDFLARE = "M16.5088 16.8447c.1475-.5068.0908-.9707-.1553-1.3154-.2246-.3164-.6045-.499-1.0615-.5205l-8.6592-.1123a.1559.1559 0 0 1-.1333-.0713c-.0283-.042-.0351-.0986-.021-.1553.0278-.084.1123-.1484.2036-.1562l8.7359-.1123c1.0351-.0489 2.1601-.8868 2.5537-1.9136l.499-1.3013c.0215-.0561.0293-.1128.0147-.168-.5625-2.5463-2.835-4.4453-5.5499-4.4453-2.5039 0-4.6284 1.6177-5.3876 3.8614-.4927-.3658-1.1187-.5625-1.794-.499-1.2026.119-2.1665 1.083-2.2861 2.2856-.0283.31-.0069.6128.0635.894C1.5683 13.171 0 14.7754 0 16.752c0 .1748.0142.3515.0352.5273.0141.083.0844.1475.1689.1475h15.9814c.0909 0 .1758-.0645.2032-.1553l.12-.4268zm2.7568-5.5634c-.0771 0-.1611 0-.2383.0112-.0566 0-.1054.0415-.127.0976l-.3378 1.1744c-.1475.5068-.0918.9707.1543 1.3164.2256.3164.6055.498 1.0625.5195l1.8437.1133c.0557 0 .1055.0263.1329.0703.0283.043.0351.1074.0214.1562-.0283.084-.1132.1485-.204.1553l-1.921.1123c-1.041.0488-2.1582.8867-2.5527 1.914l-.1406.3585c-.0283.0713.0215.1416.0986.1416h6.5977c.0771 0 .1474-.0489.169-.126.1122-.4082.1757-.837.1757-1.2803 0-2.6025-2.125-4.727-4.7344-4.727"

    private val cache = HashMap<String, Path>()
    fun path(d: String): Path = cache.getOrPut(d) { PathParser().parsePathString(d).toPath() }

    fun of(mark: ProtocolMark): String? = when (mark) {
        ProtocolMark.WireGuard, ProtocolMark.Gaming -> WIREGUARD
        ProtocolMark.Foxy -> FIREFOX
        ProtocolMark.Tor -> TOR
        ProtocolMark.OpenVpn -> OPENVPN
        ProtocolMark.Warp -> CLOUDFLARE
        else -> null
    }
}

@Composable
fun ProtocolGlyph(mark: ProtocolMark, color: Color, modifier: Modifier = Modifier, size: Dp = 16.dp) {
    val logo = ProtocolLogos.of(mark)
    if (logo != null) {
        val path = ProtocolLogos.path(logo)
        Canvas(modifier.size(size + 2.dp)) {
            val k = this.size.minDimension / 24f
            scale(k, k, pivot = Offset.Zero) { drawPath(path, color) }
        }
        return
    }
    val text = mark.badge ?: "VPN"
    Box(
        modifier
            .height(size + 2.dp)
            .widthIn(min = size + 2.dp)
            .border(1.2.dp, color, RoundedCornerShape(4.dp))
            .padding(horizontal = 2.5.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = text,
            color = color,
            maxLines = 1,
            softWrap = false,
            textAlign = TextAlign.Center,
            style = TextStyle(
                fontSize = if (text.length >= 4) 7.sp else 8.5.sp,
                lineHeight = 9.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.SansSerif,
                letterSpacing = 0.sp,
            ),
        )
    }
}
