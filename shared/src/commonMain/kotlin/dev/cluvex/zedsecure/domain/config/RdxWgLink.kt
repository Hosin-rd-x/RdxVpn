package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.KeyValueStore
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Rdx 3.8.27 beta: per-device WireGuard.
 *
 * Subscription line: `rdxwg://<domain>:<regport>?ep=<domain>:2408#❖ RDX ❖ <Country> ⟫ WireGuard`
 *
 * The line carries no keys. On first connect the app makes its own WireGuard key
 * (once per install), registers its public key at `https://<domain>:<regport>/wg/register`
 * and caches the returned peer config, so every user gets their own WireGuard peer
 * instead of one shared key. Older versions do not know the scheme and skip the line.
 */
object RdxWgLink {
    const val SCHEME = "rdxwg"

    data class Parsed(
        val regHost: String,
        val regPort: Int,
        val epHost: String,
        val epPort: Int,
        val name: String,
        /** The line names its own endpoint (e.g. a second IP of the same server): it wins over the server's answer. */
        val epExplicit: Boolean = false,
    ) {
        val registerUrl: String get() = "https://${hostForUrl(regHost)}:$regPort/wg/register"
        val cacheKey: String get() = "$regHost:$regPort|$epHost:$epPort"
    }

    fun handles(link: String): Boolean =
        link.trim().substringBefore("://", "").lowercase() == SCHEME

    fun parse(link: String): Parsed {
        val trimmed = link.trim()
        if (!handles(trimmed)) throw ConfigParseException("Not an rdxwg link")
        val rest = trimmed.substringAfter("://")
        val fragment = rest.substringAfter('#', "")
        val beforeFragment = rest.substringBefore('#')
        val query = beforeFragment.substringAfter('?', "")
        val authority = beforeFragment.substringBefore('?').substringBefore('/')
        val (regHost, regPort) = splitHostPort(authority, defaultPort = null)
            ?: throw ConfigParseException("Invalid rdxwg link: no host:port")
        if (regPort == null) throw ConfigParseException("Invalid rdxwg link: no registration port")
        val params = query.split('&').filter { it.isNotEmpty() }.associate {
            ConfigParser.percentDecode(it.substringBefore('=')).lowercase() to
                ConfigParser.percentDecode(it.substringAfter('=', ""))
        }
        val ep = params["ep"]?.takeIf { it.isNotBlank() }
        val (epHost, epPort) = ep?.let { splitHostPort(it, defaultPort = DEFAULT_WG_PORT) }
            ?.let { it.first to (it.second ?: DEFAULT_WG_PORT) }
            ?: (regHost to DEFAULT_WG_PORT)
        val name = ConfigParser.percentDecode(fragment).trim().ifBlank { "$regHost WireGuard" }
        return Parsed(regHost, regPort, epHost, epPort, name, epExplicit = ep != null)
    }

    fun parseOrNull(link: String): Parsed? = runCatching { parse(link) }.getOrNull()

    const val DEFAULT_WG_PORT = 2408

    private fun hostForUrl(host: String) = if (':' in host) "[$host]" else host

    private fun splitHostPort(text: String, defaultPort: Int?): Pair<String, Int?>? {
        val t = text.trim()
        if (t.isEmpty()) return null
        return if (t.startsWith("[")) {
            val host = t.substringAfter('[').substringBefore(']')
            val port = t.substringAfter("]:", "").toIntOrNull()
            if (host.isBlank()) null else host to (port?.takeIf { it in 1..65535 } ?: defaultPort)
        } else {
            val host = t.substringBeforeLast(':', t)
            val portText = t.substringAfterLast(':', "")
            val port = portText.toIntOrNull()?.takeIf { it in 1..65535 }
            if (host.isBlank() || (portText.isNotEmpty() && port == null)) null else host to (port ?: defaultPort)
        }
    }

    /** What /wg/register answers. */
    @Serializable
    data class RegisterResponse(
        val address: String = "",
        val server_pubkey: String = "",
        val endpoint: String = "",
        val dns: String = "",
        val mtu: Int? = null,
        val allowed_ips: String = "",
    )

    private val json = Json { ignoreUnknownKeys = true; isLenient = true; coerceInputValues = true }

    fun parseResponse(body: String): RegisterResponse {
        val r = runCatching { json.decodeFromString<RegisterResponse>(body) }
            .getOrElse { throw RdxWgException(RdxWgException.Kind.BadResponse, it.message) }
        if (r.address.isBlank() || r.server_pubkey.isBlank()) {
            throw RdxWgException(RdxWgException.Kind.BadResponse, "missing address or server_pubkey")
        }
        return r
    }

    /**
     * Builds a normal `wireguard://` link (the format the app's WireGuard core already
     * runs) from this device's private key and the server's answer.
     */
    fun toWireguardLink(parsed: Parsed, privateKey: String, r: RegisterResponse): String {
        val own = "${if (':' in parsed.epHost) "[${parsed.epHost}]" else parsed.epHost}:${parsed.epPort}"
        val endpoint = if (parsed.epExplicit) own else r.endpoint.trim().ifBlank { own }
        val conf = buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = $privateKey")
            appendLine("Address = ${r.address}")
            if (r.dns.isNotBlank()) appendLine("DNS = ${r.dns}")
            r.mtu?.takeIf { it in 576..9000 }?.let { appendLine("MTU = $it") }
            appendLine("[Peer]")
            appendLine("PublicKey = ${r.server_pubkey}")
            appendLine("AllowedIPs = ${r.allowed_ips.ifBlank { "0.0.0.0/0, ::/0" }}")
            appendLine("Endpoint = $endpoint")
            appendLine("PersistentKeepalive = 25")
        }
        return ShareLink.build(ConfigParser.parseWireguardConf(conf, remark = parsed.name))
    }

    // ---- per-install state (key, device id, cached peer configs) ----

    @kotlin.concurrent.Volatile
    var store: KeyValueStore? = null

    private const val KEY_RESOLVED_PREFIX = "rdxwg_resolved_"

    fun cachedWireguardLink(parsed: Parsed): String? =
        store?.getString(KEY_RESOLVED_PREFIX + parsed.cacheKey)?.takeIf { it.isNotBlank() }

    fun cacheWireguardLink(parsed: Parsed, wgLink: String) {
        store?.putString(KEY_RESOLVED_PREFIX + parsed.cacheKey, wgLink)
    }

    fun forget(parsed: Parsed) {
        store?.remove(KEY_RESOLVED_PREFIX + parsed.cacheKey)
    }
}

class RdxWgException(val kind: Kind, detail: String? = null) :
    Exception("rdxwg ${kind.name}${detail?.let { ": $it" } ?: ""}") {
    enum class Kind { NotRegistered, Unreachable, Rejected, BadResponse, KeyFailure }

    /** Clear Persian message for the user. */
    val persianMessage: String
        get() = when (kind) {
            Kind.NotRegistered -> "وایرگارد هنوز برای این گوشی ثبت نشده؛ یک بار وصل شوید تا ثبت شود."
            Kind.Unreachable -> "ثبت وایرگارد انجام نشد: سرور ثبت در دسترس نیست. اینترنت را چک کنید و دوباره بزنید."
            Kind.Rejected -> "ثبت وایرگارد انجام نشد: سرور درخواست را رد کرد. برنامه را به‌روز کنید یا بعداً دوباره بزنید."
            Kind.BadResponse -> "ثبت وایرگارد انجام نشد: جواب سرور قابل استفاده نبود. کمی بعد دوباره بزنید."
            Kind.KeyFailure -> "ساخت کلید وایرگارد روی این گوشی انجام نشد."
        }
}
