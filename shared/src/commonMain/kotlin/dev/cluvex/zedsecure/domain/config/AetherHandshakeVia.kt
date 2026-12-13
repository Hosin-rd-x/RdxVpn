package dev.cluvex.zedsecure.domain.config

/**
 * 3.8.27-beta.5 (Aether core v2.5.0): `--handshake-via` and `--nat64`.
 *
 * `--handshake-via` makes the HTTP/3 handshake through a helper abroad and
 * then moves the QUIC connection over to the user's own line (QUIC
 * connection migration): Cloudflare fixes the exit country at the
 * handshake, while the traffic itself goes direct, not through the helper.
 * Upstream offers a two-letter region (which starts Psiphon there) or a
 * socks5:// / http:// proxy. RdxVpn no longer ships Psiphon, so regions
 * cannot work here; instead RDX runs its own tiny helpers: a SOCKS5
 * listener that only lets TCP through to Cloudflare's WARP/MASQUE ranges
 * (443/4443/8443/8095), so it is useless as a general proxy.
 *
 * Profiles store a placeholder (`rdx:SE`), never the proxy URL; the
 * service resolves it at connect time through [connectArgs].
 *
 * Measured from bm-node on 2026-12-13 with the real v2.5.0 binary:
 * helper SE (rdx-second) → exit SE via ARN; helper TR (Turkey main IP) →
 * exit TR via IST. The Germany server was tested too but Cloudflare
 * geolocates its address as US (exit came out US via PHL/BOS, ~600 ms),
 * so it is not offered.
 */
object AetherHandshakeVia {

    const val PLACEHOLDER_PREFIX = "rdx:"

    /** Helper codes offered in the editor, in display order. */
    val HELPERS: List<String> = listOf("SE", "TR")

    /** gool NAT64 exit countries the core knows (v2.5.0). "" = auto. */
    val NAT64_COUNTRIES: List<String> = listOf("NL", "GB", "FI", "US")

    private const val HELPER_PORT = 2086
    // Shared, deliberately low-value credential: the helpers only reach
    // Cloudflare WARP endpoints over TCP (see class doc).
    private const val HELPER_USER = "rdxappe1d27b"
    private const val HELPER_PASS = "9ee7f1ca8346cad559e6ce7c"

    private val HELPER_HOSTS = mapOf(
        "SE" to "51.20.171.107",
        "TR" to "155.103.71.154",
    )

    fun placeholder(code: String): String = PLACEHOLDER_PREFIX + code.uppercase()

    /** The helper code a stored value names, or null when it is not one of ours. */
    fun helperOf(value: String?): String? {
        val v = value?.trim() ?: return null
        if (!v.startsWith(PLACEHOLDER_PREFIX, ignoreCase = true)) return null
        val code = v.substring(PLACEHOLDER_PREFIX.length).uppercase()
        return code.takeIf { it in HELPER_HOSTS }
    }

    /** Proxy URL for a helper code; null when unknown. */
    fun proxyUrl(code: String): String? {
        val host = HELPER_HOSTS[code.uppercase()] ?: return null
        return "socks5://$HELPER_USER:$HELPER_PASS@$host:$HELPER_PORT"
    }

    /** A user's own proxy URL is passed through as written. */
    private fun isOwnProxy(value: String): Boolean {
        val v = value.trim().lowercase()
        return v.startsWith("socks5://") || v.startsWith("socks5h://") ||
            v.startsWith("socks://") || v.startsWith("http://")
    }

    private fun valueFlags(args: List<String>, flag: String): List<String> {
        val out = mutableListOf<String>()
        var i = 0
        while (i < args.size) {
            val t = args[i]
            if (t == flag) {
                args.getOrNull(i + 1)?.let { out += it }
                i += 2
            } else if (t.startsWith("$flag=")) {
                out += t.substringAfter('=')
                i += 1
            } else {
                i += 1
            }
        }
        return out
    }

    private fun carriesHttp3Masque(args: List<String>): Boolean {
        val protocols = mutableSetOf<String>()
        var i = 0
        while (i < args.size) {
            val t = args[i]
            when (t.substringBefore('=')) {
                "--masque" -> protocols += "masque"
                "--mim", "--masque-in-masque" -> protocols += "mim"
                "--gool", "--wiw" -> protocols += "gool"
                "--gool-classic" -> protocols += "gool-classic"
                "--wg", "--wireguard", "--warp" -> protocols += "wg"
                "--protocol" -> {
                    val v = if ('=' in t) t.substringAfter('=') else args.getOrNull(i + 1).orEmpty().also { i++ }
                    protocols += v.lowercase().let { if (it == "warp" || it == "wireguard") "wg" else it }
                }
            }
            i++
        }
        if ("gool-classic" in protocols || "wg" in protocols) return false
        // No protocol word at all is the core's default: MASQUE.
        return protocols.isEmpty() || "masque" in protocols || "mim" in protocols || "gool" in protocols
    }

    private fun isIpv6Only(args: List<String>): Boolean =
        "-6" in args || valueFlags(args, "--ip").any { it.trim().lowercase() == "v6" } ||
            // The core refuses an IPv6 peer with --handshake-via too.
            valueFlags(args, "--peer").any { it.trim().startsWith("[") }

    /**
     * Connect-time rewrite of the final argument list:
     * - `rdx:XX` placeholders become our helper's proxy URL;
     * - a two-letter region is dropped (it would need Psiphon, not shipped);
     * - the flag is dropped entirely when the core would refuse to start
     *   with it: HTTP/2 (`--h2`), IPv6-only, `--upstream`, or a profile
     *   with no HTTP/3 MASQUE hop (classic WireGuard / classic gool).
     * Returns the new list and a note for the log (null when unchanged).
     */
    fun connectArgs(args: List<String>): Pair<List<String>, String?> {
        val values = valueFlags(args, "--handshake-via")
        if (values.isEmpty()) return args to null
        val raw = values.last().trim()
        val resolved: String? = when {
            helperOf(raw) != null -> proxyUrl(helperOf(raw)!!)
            isOwnProxy(raw) -> raw
            else -> null
        }
        val reason: String? = when {
            resolved == null -> "region/unknown helper"
            "--h2" in args || "--http2" in args -> "HTTP/2"
            isIpv6Only(args) -> "IPv6-only"
            args.any { it == "--upstream" || it.startsWith("--upstream=") } -> "--upstream"
            !carriesHttp3Masque(args) -> "no HTTP/3 MASQUE hop"
            else -> null
        }
        val stripped = buildList {
            var i = 0
            while (i < args.size) {
                val t = args[i]
                if (t == "--handshake-via") { i += 2; continue }
                if (t.startsWith("--handshake-via=")) { i += 1; continue }
                add(t); i++
            }
        }
        if (reason != null) {
            return stripped to "handshake-via dropped ($reason)"
        }
        val helper = helperOf(raw)
        return (stripped + listOf("--handshake-via", resolved!!)) to
            (if (helper != null) "handshake via RDX $helper" else "handshake via own proxy")
    }

    /** Masks a resolved proxy URL for logs. */
    fun redact(args: List<String>): List<String> = args.map {
        if (it.contains("://") && it.contains('@')) {
            it.substringBefore("://") + "://***@" + it.substringAfterLast('@')
        } else it
    }
}
