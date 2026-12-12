package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.domain.config.ProfileCountry
import dev.cluvex.zedsecure.domain.config.VpnProfile

/**
 * Rdx 3.8.27 beta: configs are never deleted for failing a ping any more.
 * Every config keeps a small quality history (successful pings, failed pings,
 * a smoothed ping, connections that worked or failed) and that history decides
 * the order: the list order, the order in which a ping test probes configs, and
 * so which configs answer first.
 */
object PingQuality {
    /** Weight of the newest ping in the smoothed average (0..1). */
    private const val EMA_NEW = 0.4

    /** Ping used for configs that have never answered, so they sort after every working one. */
    private const val UNKNOWN_PING = 5_000.0

    /** Returns [p] with one ping result folded into its history. */
    fun withPing(p: VpnProfile, pingMs: Int?, approx: Boolean, now: Long): VpnProfile {
        if (pingMs == null) return p.copy(lastPingMs = null, pingApprox = false)
        return if (pingMs > 0) {
            val avg = p.avgPingMs?.let { (it * (1 - EMA_NEW) + pingMs * EMA_NEW).toInt() } ?: pingMs
            p.copy(
                lastPingMs = pingMs,
                pingApprox = approx,
                avgPingMs = avg,
                okCount = (p.okCount + 1).coerceAtMost(CAP),
                lastOkAt = now,
            )
        } else {
            p.copy(lastPingMs = pingMs, pingApprox = false, failCount = (p.failCount + 1).coerceAtMost(CAP))
        }
    }

    fun withConnection(p: VpnProfile, ok: Boolean): VpnProfile =
        if (ok) p.copy(connectOk = (p.connectOk + 1).coerceAtMost(CAP))
        else p.copy(connectFail = (p.connectFail + 1).coerceAtMost(CAP))

    private const val CAP = 1_000

    /**
     * Lower is better. Mixes the current ping, the smoothed ping, how often the
     * config answered, and how often connecting through it actually worked.
     * A config that failed its latest ping keeps its history but is pushed back,
     * so it is out of the priority list without being thrown away.
     */
    fun score(p: VpnProfile): Double {
        val current = p.lastPingMs
        val base = when {
            current != null && current > 0 -> current * 0.6 + (p.avgPingMs ?: current) * 0.4
            p.avgPingMs != null -> p.avgPingMs * 1.5
            else -> UNKNOWN_PING
        }
        val pings = p.okCount + p.failCount
        val pingFailRatio = if (pings == 0) 0.5 else p.failCount.toDouble() / pings
        val connects = p.connectOk + p.connectFail
        val connectFailRatio = if (connects == 0) 0.3 else p.connectFail.toDouble() / connects
        var s = base * (1.0 + pingFailRatio * 1.5 + connectFailRatio * 2.0)
        // Approximate pings are guesses (UDP-only engines): trust them a bit less.
        if (current != null && current > 0 && p.pingApprox) s *= 1.15
        // A failed latest ping puts the config behind every config that answered.
        if (current != null && current < 0) s += 100_000.0
        return s
    }

    /** List order: locked first as before, then best quality first. Stable for ties. */
    fun sorted(profiles: List<VpnProfile>): List<VpnProfile> =
        profiles.withIndex().sortedWith(
            compareBy<IndexedValue<VpnProfile>>({ it.value.isLocked }, { score(it.value) }, { it.index }),
        ).map { it.value }

    /** Order in which a ping test probes configs: proven ones first, so good results show up first. */
    fun probeOrder(profiles: List<VpnProfile>): List<VpnProfile> =
        profiles.withIndex().sortedWith(compareBy<IndexedValue<VpnProfile>>({ score(it.value) }, { it.index }))
            .map { it.value }

    /** A location group of the server list. [code] is null for configs with no known country ("other"). */
    data class LocationGroup(val code: String?, val members: List<VpnProfile>) {
        val bestPing: Int? get() = members.mapNotNull { it.lastPingMs?.takeIf { ms -> ms > 0 } }.minOrNull()
        val anyApproxBest: Boolean
            get() = members.filter { (it.lastPingMs ?: -1) > 0 }.minByOrNull { it.lastPingMs!! }?.pingApprox == true
        val key: String get() = code ?: OTHER_KEY
    }

    const val OTHER_KEY = "__other__"

    /**
     * Groups configs by country (the RDX name wins, then the learned flag, as in 3.8.26).
     * Groups are ordered by their best member's score; "other" always goes last.
     * Members keep the [profiles] order inside a group.
     */
    fun groupByLocation(profiles: List<VpnProfile>): List<LocationGroup> {
        val groups = LinkedHashMap<String?, MutableList<VpnProfile>>()
        profiles.forEach { p -> groups.getOrPut(ProfileCountry.of(p)) { mutableListOf() } += p }
        return groups.map { (code, members) -> LocationGroup(code, members) }
            .sortedWith(
                compareBy<LocationGroup>(
                    { it.code == null },
                    { g -> g.members.minOfOrNull { score(it) } ?: Double.MAX_VALUE },
                ),
            )
    }
}

/** 3.8.27 beta: short names inside a location group. */
object RdxNames {
    private const val SEP = '⟫'

    /** The part after "⟫" (the protocol, e.g. "Reality", "Gaming"); the whole name when there is none. */
    fun protocolPart(name: String): String {
        if (SEP !in name) return name.trim()
        return name.substringAfterLast(SEP).trim().ifBlank { name.trim() }
    }

    /** Hossein's gaming WireGuard ("⟫ Gaming") gets its own lime tag. */
    fun isGaming(name: String): Boolean = protocolPart(name).equals("Gaming", ignoreCase = true)
}
