package dev.cluvex.zedsecure.data.net

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope

/**
 * Rdx 3.8.27 beta: the relay servers Foxy can tunnel through (VLESS + TLS + Vision,
 * one shared client id). The app races them all and uses the fastest, keeping the
 * others as an ordered fallback; only after every relay failed does Foxy dial its
 * edge directly. Foxy's exit IP stays Foxy's own: the relay only carries the
 * connection to *.fastly-masque.net.
 */
object FoxyRelays {
    data class Relay(val name: String, val address: String, val port: Int, val sni: String)

    const val UUID = "7713f32f-7cca-40ca-a1ce-084328c2f2c3"
    const val FLOW = "xtls-rprx-vision"

    val ALL: List<Relay> = listOf(
        Relay("Turkey", "155.103.71.154", 2052, "trk.hosinrdx.ir"),
        Relay("Germany", "155.103.68.243", 2052, "ger.hosinrdx.ir"),
        Relay("USA", "216.9.224.225", 2052, "usa.hosinrdx.ir"),
        Relay("Sweden", "51.20.171.107", 443, "direct2.hosinrdx.ir"),
    )

    /**
     * Orders relays by measured latency, fastest first. Relays that did not answer
     * (ms <= 0) keep their list order behind every answering relay, so a slow line
     * still has something to try.
     */
    fun rank(results: List<Pair<Relay, Long>>): List<Pair<Relay, Long>> {
        val order = ALL.withIndex().associate { it.value to it.index }
        return results.sortedWith(
            compareBy<Pair<Relay, Long>>({ it.second <= 0 }, { if (it.second > 0) it.second else 0L }, { order[it.first] ?: Int.MAX_VALUE }),
        )
    }

    /** Probes every relay at once with [probe] and returns them ranked (see [rank]). */
    suspend fun race(relays: List<Relay> = ALL, probe: suspend (Relay) -> Long): List<Pair<Relay, Long>> =
        coroutineScope {
            rank(relays.map { r -> async { r to runCatching { probe(r) }.getOrDefault(-1L) } }.awaitAll())
        }.filter { it.second > 0 }
}
