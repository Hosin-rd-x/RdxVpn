package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.domain.config.LocalProxy
import dev.cluvex.zedsecure.domain.config.ProfileCountry
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.platform.httpGetViaSocks
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.resolveHostAddress
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

object GeoLookup {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }
    private val cacheLock = Mutex()
    private val cache = HashMap<String, String>()

    private const val FAILURE_TTL_MS = 10 * 60_000L
    private val failures = HashMap<String, Long>()

    private const val RESOLVE_TIMEOUT_MS = 3_000L

    // 3.8.22: our own server answers the country first — the direct
    // api.ip.sb call is unreliable from Iran. Same JSON shape
    // ({"country_code": "SE"}), same 1h server-side cache.
    private const val GEOIP_PROXY_URL = "https://foxy-refresh.hosinrdx.ir/geoip/"

    suspend fun countryOf(host: String): String? {
        if (host.isBlank() || host == "-") return null
        val now = currentTimeMillis()
        cacheLock.withLock {
            cache[host]?.let { return it }
            failures[host]?.let { if (now - it < FAILURE_TTL_MS) return null }
        }

        val ip = withTimeoutOrNull(RESOLVE_TIMEOUT_MS) { resolveHostAddress(host) }
            ?: return null.also { rememberFailure(host) }

        // 3.8.26: Cloudflare-fronted configs resolve to Cloudflare edge IPs, whose
        // location says nothing about where the server really is — no flag
        // beats a wrong (always-American) one.
        if (isCloudflareIp(ip)) return null.also { rememberFailure(host) }

        // 3.8.26: our server still answers first (it now asks ipwho.is before
        // api.ip.sb, which mislabelled ServerQ Frankfurt as US and New York as
        // TR); then ipwho.is directly, and api.ip.sb only as the last resort.
        val code = lookup("$GEOIP_PROXY_URL$ip", directOnly = true)
            ?: lookup("https://ipwho.is/$ip")
            ?: lookup("https://api.ip.sb/geoip/$ip")

        if (code != null) cacheLock.withLock { cache[host] = code } else rememberFailure(host)
        return code
    }

    /** Country for a saved config: the name of our own RDX configs wins
     *  (`❖ RDX ❖ Germany ⟫ …`), otherwise the address is looked up. */
    suspend fun countryFor(profile: VpnProfile): String? =
        ProfileCountry.fixed(profile)
            ?: if (ProfileCountry.isFoxyLike(profile)) null else countryOf(profile.address)

    private suspend fun lookup(url: String, directOnly: Boolean = false): String? {
        val body = runCatching { httpGetViaSocks(url, socksPort = null, connectTimeoutMs = 6_000, readTimeoutMs = 6_000) }.getOrNull()
            ?: (if (directOnly) null else runCatching { httpGetViaSocks(url, socksPort = LocalProxy.SOCKS_PORT, connectTimeoutMs = 6_000, readTimeoutMs = 6_000) }.getOrNull())
            ?: return null
        return runCatching {
            val obj = json.parseToJsonElement(body).jsonObject
            obj["country_code"]?.jsonPrimitive?.content
                ?: obj["countryCode"]?.jsonPrimitive?.content
        }.getOrNull()?.trim()?.takeIf { it.length == 2 }?.uppercase()
    }

    /** Cloudflare's published IPv4 ranges (https://www.cloudflare.com/ips-v4). */
    private val CLOUDFLARE_V4 = listOf(
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    )

    fun isCloudflareIp(ip: String): Boolean {
        val lower = ip.lowercase()
        if (lower.contains(':')) {
            return CLOUDFLARE_V6_PREFIXES.any { lower.startsWith(it) }
        }
        val addr = ipv4ToLong(ip) ?: return false
        return CLOUDFLARE_V4.any { cidr ->
            val base = ipv4ToLong(cidr.substringBefore('/')) ?: return@any false
            val bits = cidr.substringAfter('/').toInt()
            val mask = if (bits == 0) 0L else (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
            (addr and mask) == (base and mask)
        }
    }

    private val CLOUDFLARE_V6_PREFIXES = listOf(
        "2400:cb00:", "2606:4700:", "2803:f800:", "2405:b500:", "2405:8100:", "2a06:98c", "2c0f:f248:",
    )

    private fun ipv4ToLong(ip: String): Long? {
        val parts = ip.trim().split('.')
        if (parts.size != 4) return null
        var v = 0L
        for (p in parts) {
            val n = p.toIntOrNull() ?: return null
            if (n !in 0..255) return null
            v = (v shl 8) or n.toLong()
        }
        return v
    }

    private suspend fun rememberFailure(host: String) {
        cacheLock.withLock { failures[host] = currentTimeMillis() }
    }
}
