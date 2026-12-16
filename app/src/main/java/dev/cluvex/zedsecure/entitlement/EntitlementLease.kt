package dev.cluvex.zedsecure.entitlement

internal data class EntitlementReply(val active: Boolean, val expiresAt: Long, val serverTime: Long)

/** A process-local lease, anchored to elapsedRealtime before the request. Never persisted. */
internal class EntitlementLease private constructor(private val startMs: Long, val endMs: Long) {
    fun allows(nowMs: Long): Boolean = nowMs >= startMs && nowMs < endMs

    companion object {
        fun issue(reply: EntitlementReply, startMs: Long): EntitlementLease? {
            if (!reply.active || reply.serverTime <= 0 || reply.expiresAt <= reply.serverTime || startMs < 0) return null
            val seconds = (reply.expiresAt - reply.serverTime - 1).coerceAtMost(300)
            val duration = seconds * 1000
            if (duration == 0L || startMs > Long.MAX_VALUE - duration) return null
            return EntitlementLease(startMs, startMs + duration)
        }
    }
}
