package dev.cluvex.zedsecure.core

internal class UidTrafficCounter {
    private var lastUidRx = -1L
    private var lastUidTx = -1L

    fun reset() {
        lastUidRx = -1L
        lastUidTx = -1L
    }

    fun sample(rx: Long, tx: Long): Pair<Long, Long> {
        // TrafficStats.UNSUPPORTED is -1; keep the previous baseline.
        if (rx == -1L || tx == -1L) return 0L to 0L
        val delta = if (lastUidRx < 0) {
            0L to 0L
        } else {
            (rx - lastUidRx).coerceAtLeast(0) to (tx - lastUidTx).coerceAtLeast(0)
        }
        lastUidRx = rx
        lastUidTx = tx
        return delta
    }
}

internal data class TrafficSample(val downBps: Long, val upBps: Long, val totalDown: Long, val totalUp: Long)

internal class SessionTraffic {
    private var totalDown = 0L
    private var totalUp = 0L

    fun record(down: Long, up: Long, waitedMs: Long): TrafficSample {
        totalDown += down
        totalUp += up
        val seconds = (waitedMs / 1000L).coerceAtLeast(1L)
        return TrafficSample(down / seconds, up / seconds, totalDown, totalUp)
    }
}
