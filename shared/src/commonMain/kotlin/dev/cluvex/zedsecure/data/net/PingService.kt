package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.core.CoreProbe
import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.core.VpnManager
import dev.cluvex.zedsecure.domain.config.CustomConfig
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.httpTimedTransfer
import dev.cluvex.zedsecure.platform.ikeSaInitMillis
import dev.cluvex.zedsecure.platform.wireguardHandshakeMillis
import dev.cluvex.zedsecure.platform.tcpConnectMillis
import dev.cluvex.zedsecure.platform.sstpProbeMillis
import dev.cluvex.zedsecure.platform.tlsHandshakeMillis
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.joinAll
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

object PingService {
    @kotlin.concurrent.Volatile
    var probeOptions: () -> dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.BuildOptions =
        { dev.cluvex.zedsecure.domain.config.XrayJsonBuilder.BuildOptions() }

    private const val TCP_TIMEOUT_MS = 2_500

    private const val REAL_PING_CONCURRENCY = 16

    private const val GEO_CONCURRENCY = 8

    /**
     * Upper bound for waiting on country lookups after the pings finish.
     * Lookups are cheap now (our server answers first, 1h cache), but a
     * dead geo service must never stall the test forever.
     */
    private const val GEO_WAIT_MS = 60_000L

    const val FAILED_PING = -1

    private const val PRECHECK_TIMEOUT_MS = 2_500

    /**
     * SSTP servers are volunteer machines, often behind slow links, and
     * the probe does a full TCP + TLS + greeting round-trip before the
     * server answers. 2.5s calls too many live servers dead, so give the
     * SSTP probe its own patient budget.
     */
    private const val SSTP_PROBE_TIMEOUT_MS = 10_000

    private const val PROBE_TIMEOUT_MS = 8_000L

    private const val QUICK_FAILURE_MS = 3_000L

    private const val REQUEST_PROBE_TIMEOUT_MS = 8_000

    private const val CUSTOM_PROBE_CONCURRENCY = 8

    private val geoScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /** 3.8.27 beta: ids whose latest ping is an estimate (shown with "~"). */
    private val approxIds = java.util.concurrent.ConcurrentHashMap<String, Boolean>()

    fun isApprox(id: String): Boolean = approxIds[id] == true

    /** A ping result and whether it is only an estimate. */
    data class Measured(val ms: Long, val approx: Boolean)

    /** Ports tried, in order, to estimate the distance to a host when the protocol itself cannot be timed. */
    private val APPROX_PORTS = listOf(443, 80, 22, 8443, 2053)

    /** Rough ping to [host]: TCP connect to the given port first, then to common open ports. */
    suspend fun approxHostPing(host: String, preferredPort: Int? = null): Long {
        val h = host.trim()
        if (h.isBlank() || h == "-" || h in NON_HOSTS) return -1L
        val ports = (listOfNotNull(preferredPort?.takeIf { it in 1..65535 }) + APPROX_PORTS).distinct()
        for (port in ports) {
            val ms = runCatching { tcpConnectMillis(h, port, 1_800) }.getOrDefault(-1L)
            if (ms > 0) return ms
        }
        return -1L
    }

    private val NON_HOSTS = setOf("psiphon", "tor", "auto", "chain", "cross", "sni-spoof")

    /** Well-known endpoints used to estimate serverless tunnels (Psiphon, Tor): the first hop they need. */
    private val PSIPHON_HINTS = listOf("1.1.1.1" to 443, "8.8.8.8" to 53, "www.google.com" to 443)
    private val TOR_HINTS = listOf("128.31.0.39" to 9131, "86.59.21.38" to 80, "45.66.33.45" to 80)

    private suspend fun firstAnswer(hints: List<Pair<String, Int>>): Long {
        for ((h, p) in hints) {
            val ms = runCatching { tcpConnectMillis(h, p, 2_000) }.getOrDefault(-1L)
            if (ms > 0) return ms
        }
        return -1L
    }

    private suspend fun dnsTunnelPing(profile: VpnProfile): Long {
        val domain = profile.address.trim()
        val resolvers = (profile.dnsTunnelSettings()?.resolvers ?: profile.masterDnsSettings()?.resolvers).orEmpty()
            .split(',', '\n').map { it.trim() }.filter { it.isNotEmpty() }
            .map { it.substringBefore(':') }
            .ifEmpty { listOf("8.8.8.8", "1.1.1.1") }
        for (resolver in resolvers.take(3)) {
            val started = currentTimeMillis()
            val r = runCatching {
                dev.cluvex.zedsecure.platform.dnsQuery(
                    resolver, 53, domain.ifBlank { "google.com" },
                    dev.cluvex.zedsecure.platform.DnsRecordType.A,
                    dev.cluvex.zedsecure.platform.DnsTransport.UDP, 2_500,
                )
            }.getOrNull()
            if (r != null && r.responded) return (currentTimeMillis() - started).coerceAtLeast(1)
            val tcp = runCatching { tcpConnectMillis(resolver, 53, 1_800) }.getOrDefault(-1L)
            if (tcp > 0) return tcp
        }
        return -1L
    }

    /**
     * 3.8.27 beta: one ping for every kind of config.
     * - real mode: real delay through the core where a core can be probed,
     *   falling back to an estimate so nothing stays without a number unless the host is dead;
     * - TCP mode: TCP connect for TCP protocols; UDP-only protocols and tunnels get an estimate.
     */
    suspend fun measureAny(
        profile: VpnProfile,
        useRealDelay: Boolean,
        url: String,
        chainConfig: (VpnProfile) -> String? = { null },
        bestOf: (VpnProfile) -> Int? = { null },
    ): Measured {
        // Auto-select: the best member's ping (no extra traffic).
        if (profile.isAutoSelect) {
            val best = bestOf(profile)
            return Measured(best?.toLong() ?: -1L, approx = true)
        }
        if (profile.isFoxy) {
            val ms = foxyRealDelay(profile, url, preferRelay = !useRealDelay)
            return Measured(ms, approx = false)
        }
        if (profile.isRdxWg) {
            // 3.8.27-beta.2: a real WireGuard handshake with this install's own key once
            // it is registered; before the first connect only the registration port
            // can be timed, which stays marked as an estimate.
            wireguardLinkOf(profile)?.let { wg ->
                val ms = wireguardPing(profile, wg)
                if (ms > 0) return Measured(ms, approx = false)
            }
            return Measured(approxHostPing(profile.address, profile.port), approx = true)
        }
        if (profile.protocol == "WIREGUARD") {
            wireguardLinkOf(profile)?.let { wg ->
                val ms = wireguardPing(profile, wg)
                if (ms > 0) return Measured(ms, approx = false)
            }
        }
        if (profile.isSstp) {
            val ms = if (useRealDelay) measureProfile(profile, url, chainConfig) else tcpPing(profile.address, profile.port)
            return Measured(ms, approx = false)
        }
        if (profile.isDnsBasedTunnel) return Measured(dnsTunnelPing(profile), approx = true)
        if (profile.isPsiphon) return Measured(firstAnswer(PSIPHON_HINTS), approx = true)
        if (profile.isTor) return Measured(firstAnswer(TOR_HINTS), approx = true)
        if (profile.isIkev2) {
            // 3.8.27-beta.2: the IKE daemon's own answer to IKE_SA_INIT on UDP 500 (exact);
            // TCP to the same host only when it stays silent.
            val host = profile.ikev2Settings()?.server?.takeIf { it.isNotBlank() } ?: profile.address
            val ike = runCatching { ikeSaInitMillis(host, 500, UDP_PROBE_TIMEOUT_MS) }.getOrDefault(-1L)
            if (ike > 0) return Measured(ike, approx = false)
            return Measured(approxHostPing(host, 443), approx = true)
        }
        if (profile.isCrossChain || profile.isProxyChain) {
            val ms = if (useRealDelay || profile.isProxyChain) measureProfile(profile, url, chainConfig) else -1L
            if (ms > 0) return Measured(ms, approx = false)
            val first = bestOf(profile)
            return Measured(first?.toLong() ?: -1L, approx = true)
        }
        val tcpCapable = profile.port in 1..65535 && shouldPrecheckOrTunnel(profile)
        if (profile.isManagedTunnel && !profile.isSingBoxConfig) {
            // SSH, OpenConnect, SNI-spoof, Aether-like tunnels: TCP to their own server.
            if (profile.port in 1..65535 && profile.address.isNotBlank() && profile.address !in NON_HOSTS) {
                val ms = tcpPing(profile.address, profile.port)
                if (ms > 0) return Measured(ms, approx = false)
            }
            return Measured(approxHostPing(profile.address, null), approx = true)
        }
        if (profile.isAether) return Measured(approxHostPing(profile.address, null), approx = true)
        if (useRealDelay) {
            val ms = measureProfile(profile, url, chainConfig)
            if (ms > 0) return Measured(ms, approx = false)
            // The core could not reach the target: estimate so a reachable host still shows a number.
            val est = approxHostPing(profile.address, profile.port.takeIf { tcpCapable })
            return Measured(est, approx = est > 0)
        }
        if (tcpCapable) {
            val ms = tcpPing(profile.address, profile.port)
            if (ms > 0) return Measured(ms, approx = false)
        }
        // 3.8.27-beta.2: UDP-only protocols (Hysteria2, TUIC, MASQUE...) cannot be timed
        // with TCP, so ask the core for a real delay before falling back to an estimate.
        if (!tcpCapable && !profile.isCustom && profile.protocol in UDP_OUTBOUND_PROTOCOLS &&
            profile.protocol != "AMNEZIAWG"
        ) {
            val ms = runCatching { measureProfile(profile, url, chainConfig) }.getOrDefault(-1L)
            if (ms > 0) return Measured(ms, approx = false)
        }
        // TCP failed or nothing above could time it: estimate.
        val est = approxHostPing(profile.address, null)
        return Measured(est, approx = est > 0)
    }

    /** Single-config ping from a card's menu (same rules as a full test). */
    suspend fun measureOne(
        profile: VpnProfile,
        useRealDelay: Boolean,
        all: List<VpnProfile>,
        url: String = NetworkInfoRepository.DELAY_TEST_URL,
    ): Measured = withContext(Dispatchers.IO) {
        val m = runCatching { measureAny(profile, useRealDelay, url, bestOf = { bestMemberPing(it, all) }) }
            .getOrElse { Measured(-1L, false) }
        approxIds[profile.id] = m.ms > 0 && m.approx
        m
    }

    private fun shouldPrecheckOrTunnel(profile: VpnProfile): Boolean =
        profile.address.isNotBlank() && profile.address != "-" && profile.address !in NON_HOSTS &&
            (shouldPrecheck(profile) || (!profile.isCustom && !profile.isSingBox && !profile.isSingBoxConfig &&
                profile.protocol !in UDP_OUTBOUND_PROTOCOLS))

    suspend fun tcpPing(host: String, port: Int, timeoutMs: Int = TCP_TIMEOUT_MS): Long =
        withContext(Dispatchers.IO) { tcpConnectMillis(host, port, timeoutMs) }

    suspend fun realDelay(
        profile: VpnProfile,
        url: String = NetworkInfoRepository.DELAY_TEST_URL,
        chainConfig: (VpnProfile) -> String? = { null },
    ): Long = withContext(Dispatchers.IO) { measureProfile(profile, url, chainConfig) }

    suspend fun activeConnectionHealth(
        url: String = NetworkInfoRepository.DELAY_TEST_URL,
    ): CoreProbe.DelayOutcome = withContext(Dispatchers.IO) {
        val first = probeActiveConnection(url)
        if (first.ok) return@withContext first
        if (url != NetworkInfoRepository.DELAY_TEST_URL2) {
            val second = probeActiveConnection(NetworkInfoRepository.DELAY_TEST_URL2)
            if (second.ok) return@withContext second
            return@withContext CoreProbe.DelayOutcome(-1L, second.error ?: first.error)
        }
        first
    }

    private suspend fun probeActiveConnection(url: String): CoreProbe.DelayOutcome {
        val kind = VpnManager.activeKind.value
        if (runsXrayCore(kind) || kind == null) {
            val viaCore = runCatching { CoreProbe.measureDelayDetailed(url) }
                .getOrElse { CoreProbe.DelayOutcome(-1L, it.message) }
            // 3.8.27-beta.5: "core instance is nil" means Xray is simply not
            // running (IKEv2/SSTP/... own the tunnel, or the kind was lost).
            // That is never a traffic fault: fall back to a plain HTTP
            // probe, which the system routes through whatever VPN is up.
            if (viaCore.ok || !coreNotRunning(viaCore.error)) return viaCore
        }
        return httpProbe(url)
    }

    /** True for the Xray core's "not started" errors, which say nothing about traffic. */
    fun coreNotRunning(error: String?): Boolean {
        val e = error?.lowercase() ?: return false
        return "instance is nil" in e || "core not started" in e ||
            "core is not running" in e || "not running" in e && "core" in e
    }

    private suspend fun httpProbe(url: String): CoreProbe.DelayOutcome {
        return runCatching {
            val timing = httpTimedTransfer(
                url,
                socksPort = VpnManager.activeSocksPort,
                upload = false,
                uploadBytes = 0,
                connectTimeoutMs = REQUEST_PROBE_TIMEOUT_MS,
                readTimeoutMs = REQUEST_PROBE_TIMEOUT_MS,
            )
            CoreProbe.DelayOutcome((timing.ttfbNanos / 1_000_000).coerceAtLeast(1), null)
        }.getOrElse { CoreProbe.DelayOutcome(-1L, it.message ?: it.toString()) }
    }

    /** Kinds that really run the Xray core. Null (unknown) is probed via the core
     *  first, but falls back to plain HTTP when the core is not running. */
    fun runsXrayCore(kind: String?): Boolean =
        kind == VpnManager.KIND_XRAY ||
            kind == VpnManager.KIND_CROSS_CHAIN

    suspend fun realDelayOfActiveConnection(
        url: String = NetworkInfoRepository.DELAY_TEST_URL,
    ): Long = withContext(Dispatchers.IO) {
        val viaCore = runCatching { CoreProbe.measureDelay(url) }.getOrDefault(-1L)
        if (viaCore > 0) return@withContext viaCore

        if (url != NetworkInfoRepository.DELAY_TEST_URL2) {
            val viaSecond =
                runCatching { CoreProbe.measureDelay(NetworkInfoRepository.DELAY_TEST_URL2) }
                    .getOrDefault(-1L)
            if (viaSecond > 0) return@withContext viaSecond
        }

        if (VpnManager.activeSocksPort != null) return@withContext -1L
        val host = url.substringAfter("://", url).substringBefore('/').substringBefore(':')
        val port = if (url.startsWith("http://", true)) 80 else 443
        if (host.isBlank()) -1L else runCatching { tcpConnectMillis(host, port, TCP_TIMEOUT_MS) }
            .getOrDefault(-1L)
    }

    suspend fun measureAll(
        profiles: List<VpnProfile>,
        useRealDelay: Boolean,

        concurrency: Int = REAL_PING_CONCURRENCY,
        delayUrl: String = NetworkInfoRepository.DELAY_TEST_URL,

        chainConfig: (VpnProfile) -> String? = { null },
        detectCountry: Boolean = false,
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> },
        onResult: (id: String, ms: Int?, countryCode: String?) -> Unit,

    ) = withContext(Dispatchers.IO) {
        val realPermits = concurrency.takeIf { it in 1..128 } ?: REAL_PING_CONCURRENCY
        val url = delayUrl.ifBlank { NetworkInfoRepository.DELAY_TEST_URL }
        val permits = Semaphore(if (useRealDelay) realPermits else realPermits * 2)

        val customPermits = Semaphore(minOf(realPermits, CUSTOM_PROBE_CONCURRENCY))
        val geoPermits = Semaphore(GEO_CONCURRENCY)

        // 3.8.27 beta: every config gets a ping (estimates where nothing better exists),
        // and configs with a better history are probed first.
        val targets = PingQuality.probeOrder(profiles)
        val bestOf: (VpnProfile) -> Int? = { p -> bestMemberPing(p, profiles) }
        val total = targets.size
        var done = 0
        val doneLock = Semaphore(1)
        onProgress(0, total)
        targets.map { profile ->
            launch(Dispatchers.IO) {
                val heavy = useRealDelay || profile.isProxyChain
                val pool = if (heavy && profile.isCustom) customPermits else permits
                val measured = pool.withPermit {
                    runCatching { measureAny(profile, useRealDelay, url, chainConfig, bestOf) }
                        .getOrElse { Measured(-1L, false) }
                }
                val ms = measured.ms

                val latency = if (ms > 0) ms.toInt() else FAILED_PING
                approxIds[profile.id] = latency > 0 && measured.approx

                onResult(profile.id, latency, profile.countryCode)
                doneLock.withPermit { onProgress(++done, total) }

                // 3.8.27-beta.3: RDX names and Foxy relays already know their
                // country; a Fastly MASQUE host is never geo-looked-up (always "US").
                val named = dev.cluvex.zedsecure.domain.config.ProfileCountry.fixed(profile)
                if (detectCountry && latency > 0 && named != null && named != profile.countryCode) {
                    onResult(profile.id, latency, named)
                } else if (detectCountry && latency > 0 && profile.countryCode == null &&
                    !dev.cluvex.zedsecure.domain.config.ProfileCountry.isFoxyLike(profile)
                ) {
                    geoScope.launch {
                        val country = geoPermits.withPermit { GeoLookup.countryFor(profile) }
                        if (country != null) onResult(profile.id, latency, country)
                    }
                }
            }
        }.joinAll()
        // 3.8.22: country answers arrive after the pings (fire-and-forget
        // geo jobs). Wait for them — bounded — so callers that flush right
        // after measureAll() persist the flags too, instead of losing them
        // when the app restarts. Late answers still land in memory, as before.
        withTimeoutOrNull(GEO_WAIT_MS) {
            geoScope.coroutineContext[Job]?.children?.toList()?.joinAll()
        }
    }

    /** Best known ping among an auto-select group's or a chain's members. */
    private fun bestMemberPing(p: VpnProfile, all: List<VpnProfile>): Int? {
        val members: List<VpnProfile> = when {
            p.isAutoSelect -> {
                val sub = p.autoSelectSettings()?.subscriptionId
                all.filter { !it.isAutoSelect && (sub == null || it.subscriptionId == sub) }
            }
            p.isProxyChain -> p.proxyChainSettings()?.mapNotNull { id -> all.firstOrNull { it.id == id } }?.take(1).orEmpty()
            p.isCrossChain -> p.crossChainSettings()?.let { (a, _) -> all.filter { it.id == a } }.orEmpty()
            else -> emptyList()
        }
        return members.mapNotNull { it.lastPingMs?.takeIf { ms -> ms > 0 } }.minOrNull()
    }

    /** The runnable wireguard:// link: the cached per-device peer for rdxwg, the link itself otherwise. */
    private fun wireguardLinkOf(profile: VpnProfile): String? {
        val link = (profile.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.Link)?.link ?: return null
        if (profile.isRdxWg) {
            val parsed = dev.cluvex.zedsecure.domain.config.RdxWgLink.parseOrNull(link) ?: return null
            return dev.cluvex.zedsecure.domain.config.RdxWgLink.cachedWireguardLink(parsed)
        }
        return link.takeIf { profile.protocol == "WIREGUARD" }
    }

    /**
     * Real WireGuard handshake time. Never probed for the config that is connected
     * right now: a second handshake with the same key would make the server move the
     * live session to the probe's address. The live tunnel's own delay is used then.
     */
    private suspend fun wireguardPing(profile: VpnProfile, wgLink: String): Long {
        val st = VpnManager.status.value
        if (st.serverName == profile.name && st.state != dev.cluvex.zedsecure.domain.model.ConnectionState.Idle) {
            return runCatching { realDelayOfActiveConnection() }.getOrDefault(-1L)
        }
        val server = runCatching { dev.cluvex.zedsecure.domain.config.ConfigParser.parse(wgLink) }.getOrNull() ?: return -1L
        if (server.secretKey.isBlank() || server.peerPublicKey.isBlank() || server.port !in 1..65535) return -1L
        val ms = runCatching {
            wireguardHandshakeMillis(
                server.address.trim().removePrefix("[").removeSuffix("]"),
                server.port, server.secretKey, server.peerPublicKey, server.reserved, UDP_PROBE_TIMEOUT_MS,
            )
        }.getOrDefault(-1L)
        if (ms <= 0) LogBus.append("W/Ping no WireGuard handshake answer from ${server.address}:${server.port} for ${profile.name}")
        return ms
    }

    private suspend fun measureProfile(
        profile: VpnProfile,
        url: String,
        chainConfig: (VpnProfile) -> String? = { null },
    ): Long {
        // No xray core can speak SSTP, so measure it the way the client does:
        // TCP + TLS + the SSTP greeting, timed up to the server's own reply.
        if (profile.isSstp) {
            return runCatching {
                sstpProbeMillis(profile.address, profile.port, SSTP_PROBE_TIMEOUT_MS)
            }.getOrElse { -1L }
        }
        if (profile.isFoxy) return foxyRealDelay(profile, url)
        val config = if (profile.isProxyChain) {
            chainConfig(profile) ?: return -1L
        } else {
            if (shouldPrecheck(profile)) {
                if (tcpConnectMillis(profile.address, profile.port, PRECHECK_TIMEOUT_MS) < 0) return -1L
            }

            runCatching { profile.toXrayConfigJson(options = probeOptions(), forSpeedtest = true) }.getOrElse { return -1L }
        }
        val started = currentTimeMillis()
        val first = probeWithTimeout(profile, config, url)
        if (first >= 0 || currentTimeMillis() - started > QUICK_FAILURE_MS) return first
        return probeWithTimeout(profile, config, url)
    }

    private suspend fun foxyRealDelay(profile: VpnProfile, url: String, preferRelay: Boolean = false): Long {
        val socks = VpnManager.activeSocksPort
        if (socks != null && VpnManager.activeKind.value == VpnManager.KIND_FOXY &&
            VpnManager.status.value.serverName == profile.name
        ) {
            val timing = runCatching {
                httpTimedTransfer(
                    url,
                    socksPort = socks,
                    upload = false,
                    uploadBytes = 0,
                    connectTimeoutMs = REQUEST_PROBE_TIMEOUT_MS,
                    readTimeoutMs = REQUEST_PROBE_TIMEOUT_MS,
                )
            }.getOrNull()
            if (timing != null) return (timing.ttfbNanos / 1_000_000).coerceAtLeast(1)
        }
        // 3.8.27 beta: Foxy connects through the fastest of several relays; the ping is the
        // hop the connection really takes (the fastest relay), the same race the app runs.
        val relay = FoxyRelays.race { r ->
            runCatching { tcpConnectMillis(r.address, r.port, PRECHECK_TIMEOUT_MS) }.getOrDefault(-1L)
        }.firstOrNull()?.second ?: -1L
        if (relay > 0 && preferRelay) return relay
        if (profile.address.isBlank() || profile.port !in 1..65535) return relay
        val direct = runCatching { tlsHandshakeMillis(profile.address, profile.port, PRECHECK_TIMEOUT_MS) }.getOrDefault(-1L)
        return when {
            relay > 0 -> relay
            direct > 0 -> direct
            else -> -1L
        }
    }

    fun shouldPrecheck(profile: VpnProfile): Boolean {
        if (profile.address.isBlank() || profile.address == "-") return false
        if (profile.port !in 1..65535) return false
        if (profile.isCustom) {
            val raw = profile.rawPayload() ?: return false
            return CustomConfig.tcpProbeable(raw)
        }

        (profile.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.SingBox)?.let { src ->
            val servers = dev.cluvex.zedsecure.domain.config.SingBoxJson.servers(src.json)
            val server = servers.firstOrNull() ?: return false
            return !server.udp && !src.json.contains("\"detour\"")
        }
        if (profile.isSingBoxConfig) return false
        return profile.protocol !in UDP_OUTBOUND_PROTOCOLS
    }

    private const val UDP_PROBE_TIMEOUT_MS = 1_500

    private val UDP_OUTBOUND_PROTOCOLS = setOf("WIREGUARD", "AMNEZIAWG", "HYSTERIA", "MASQUE")

    private suspend fun probeWithTimeout(profile: VpnProfile, config: String, url: String): Long =
        withContext(Dispatchers.IO) {
            val job = async(Dispatchers.IO) {
                runCatching { CoreProbe.measureOutboundDelay(config, url) }
                    .getOrElse {
                        LogBus.append("W/PingService real delay failed for ${profile.name}: ${it.message}")
                        -1L
                    }
            }
            withTimeoutOrNull(PROBE_TIMEOUT_MS) { job.await() } ?: run {
                job.cancel()
                LogBus.append("W/PingService real delay timed out for ${profile.name}")
                -1L
            }
        }
}
