package dev.cluvex.zedsecure.domain.config

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * RDX 3.8.27-beta.6: a whole .ovpn profile on one line, so OpenVPN can live in a
 * subscription next to the other protocols.
 *
 *     ovpn://<base64url of the .ovpn text, no padding>#<percent-encoded name>
 *
 * The body is the unchanged .ovpn file, so the line goes through the same
 * [OvpnConfig] conversion as a file import. Older versions skip the line: the
 * scheme is not one they know, and the body carries no bare OpenVPN directives
 * that their whole-text .ovpn check could pick up.
 */
@OptIn(ExperimentalEncodingApi::class)
object OvpnLink {
    const val SCHEME = "ovpn://"

    private val codec = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT_OPTIONAL)

    fun isOvpnLink(text: String): Boolean = text.trim().startsWith(SCHEME, ignoreCase = true)

    fun build(name: String, ovpnText: String): String {
        val body = Base64.UrlSafe.withPadding(Base64.PaddingOption.ABSENT)
            .encode(ovpnText.encodeToByteArray())
        val remark = name.trim().takeIf { it.isNotEmpty() }?.let { "#" + percentEncode(it) }.orEmpty()
        return SCHEME + body + remark
    }

    /** (name, .ovpn text), or null when the line is not a readable ovpn:// line. */
    fun parse(text: String): Pair<String, String>? {
        val trimmed = text.trim()
        if (!isOvpnLink(trimmed)) return null
        val rest = trimmed.substring(SCHEME.length)
        val body = rest.substringBefore('#').trim().trimEnd('=')
        if (body.isEmpty()) return null
        val ovpn = runCatching {
            // Tolerate the standard alphabet too (a line someone re-encoded by hand).
            codec.decode(body.replace('+', '-').replace('/', '_')).decodeToString()
        }.getOrNull()?.takeIf { OvpnConfig.looksLikeOvpn(it) } ?: return null
        val name = ConfigParser.percentDecode(rest.substringAfter('#', "")).trim()
        return name to ovpn
    }

    private fun percentEncode(s: String): String = buildString {
        s.encodeToByteArray().forEach { b ->
            val c = b.toInt() and 0xff
            val ch = c.toChar()
            if (ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' || ch in "-._~") append(ch)
            else {
                append('%')
                append("0123456789ABCDEF"[c shr 4])
                append("0123456789ABCDEF"[c and 0x0f])
            }
        }
    }
}
