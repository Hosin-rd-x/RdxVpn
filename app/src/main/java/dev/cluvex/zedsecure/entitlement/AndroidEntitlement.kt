package dev.cluvex.zedsecure.entitlement

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import dev.cluvex.zedsecure.BuildConfig
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.ZedSecureApp
import java.io.File
import java.io.InterruptedIOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

internal class AndroidEntitlement(
    private val scope: CoroutineScope,
    private val nowMs: () -> Long,
    private val scheduleExpiry: (Long?) -> Unit,
    private val exchange: (suspend (String?) -> Pair<EntitlementReply, Notice>)?,
) {
    constructor(context: Context) : this(
        CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate),
        SystemClock::elapsedRealtime,
        { LeaseExpiryReceiver.schedule(context, it) },
        entitlementExchange(context),
    )

    enum class Notice { None, Unavailable, TrialUsed, CodeRejected }
    data class State(
        val lease: EntitlementLease? = null,
        val busy: Boolean = false,
        val notice: Notice = Notice.None,
        val serverExpirySeconds: Long? = null,
        val generation: Long = 0,
    )

    private val mutable = MutableStateFlow(State())
    val state = mutable.asStateFlow()
    private var expiryJob: Job? = null
    private var refreshJob: Job? = null
    private var request: Job? = null
    private var lastRequest = -15_000L
    private var retryAt: Long? = null
    private var nextBackoffMs = INITIAL_BACKOFF_MS

    fun allows(): Boolean = state.value.lease?.allows(nowMs()) == true

    /** Bound to the actual engine or operation lifetime; emits immediately if already locked. */
    fun observeLoss(owner: CoroutineScope, stop: () -> Unit): Job {
        val generation = state.value.generation
        return owner.launch {
            state.first { it.generation != generation || it.lease?.allows(nowMs()) != true }
            stop()
        }
    }

    fun resume() = scope.launch {
        enforceExpiry()
        val recovery = retryAt
        if (recovery != null) {
            if (nowMs() >= recovery) refresh()
            return@launch
        }
        if (!allows() || nowMs() - lastRequest >= REFRESH_INTERVAL_MS) {
            if (nowMs() - lastRequest >= 15_000) refresh()
        }
    }

    fun refresh() = submit(null)
    fun redeem(code: String) = submit(code)

    private fun submit(code: String?) = scope.launch {
        if (request?.isActive == true) return@launch
        val startedAt = nowMs()
        if (code == null && startedAt < (retryAt ?: startedAt)) return@launch
        if (code != null && !CODE.matches(code)) {
            mutable.value = mutable.value.copy(notice = Notice.CodeRejected)
            return@launch
        }
        refreshJob?.cancel()
        val send = exchange
        if (send == null) {
            publish(null, Notice.Unavailable)
            return@launch
        }
        lastRequest = startedAt
        mutable.value = mutable.value.copy(busy = true, notice = Notice.None)
        request = scope.launch {
            val outcome = try {
                send(code)
            } catch (e: CancellationException) {
                throw e
            } catch (e: EntitlementHttp.Rejected) {
                if (e.code in 500..599) {
                    onTransientFailure()
                    return@launch
                }
                null to if (code != null && e.code == 400) Notice.CodeRejected else Notice.Unavailable
            } catch (_: InterruptedIOException) {
                onTransientFailure()
                return@launch
            } catch (_: EntitlementHttp.TransportFailure) {
                onTransientFailure()
                return@launch
            } catch (_: Exception) {
                null to Notice.Unavailable
            }
            retryAt = null
            nextBackoffMs = INITIAL_BACKOFF_MS
            if (outcome.first == null && outcome.second == Notice.CodeRejected && allows()) {
                // A rejected code does not revoke an otherwise valid lease.
                mutable.value = mutable.value.copy(busy = false, notice = Notice.CodeRejected)
                retryIfActive()
            } else {
                publish(outcome.first?.let { EntitlementLease.issue(it, startedAt) }, outcome.second, outcome.first?.expiresAt)
            }
        }
    }

    private fun onTransientFailure() {
        // Never publish a replacement lease or move the expiry alarm on failure.
        enforceExpiry()
        mutable.value = mutable.value.copy(busy = false, notice = Notice.Unavailable)
        val backoff = nextBackoffMs
        nextBackoffMs = (backoff * 2).coerceAtMost(REFRESH_INTERVAL_MS)
        val deadline = nowMs() + backoff
        retryAt = deadline
        refreshJob = scope.launch {
            // Only retry status/trial. A dropped redeem response may already have consumed the code.
            while (nowMs() < deadline) delay((deadline - nowMs()).coerceAtLeast(1))
            refresh()
        }
    }

    private fun publish(candidate: EntitlementLease?, notice: Notice, serverExpirySeconds: Long? = null) {
        expiryJob?.cancel()
        val now = nowMs()
        val lease = candidate?.takeIf { it.allows(now) }
        val previous = mutable.value
        // StateFlow may conflate a denial followed by rapid renewal. Keep a
        // generation so existing tunnels still observe the discontinuity.
        val gap = previous.lease != null && (lease == null || !previous.lease.allows(now))
        val generation = if (gap) previous.generation + 1 else previous.generation
        mutable.value = State(lease, notice = notice, serverExpirySeconds = serverExpirySeconds, generation = generation)
        scheduleExpiry(lease?.endMs)
        if (lease == null) return
        expiryJob = scope.launch {
            // Recheck elapsed time rather than assuming coroutine delay includes device sleep.
            waitForExpiry(lease)
            enforceExpiry()
        }
        retryIfActive()
    }

    private suspend fun waitForExpiry(lease: EntitlementLease) {
        while (lease.allows(nowMs())) {
            delay((lease.endMs - nowMs()).coerceIn(1, 1_000))
        }
    }

    // Also called by the wakeup alarm: Handler-backed coroutine timers can
    // otherwise drift across suspend, while elapsedRealtime never does.
    fun enforceExpiry() {
        if (!allows() && mutable.value.lease != null) {
            val previous = mutable.value
            mutable.value = previous.copy(lease = null, serverExpirySeconds = null, generation = previous.generation + 1)
        }
    }

    private fun retryIfActive() {
        refreshJob = scope.launch {
            delay(REFRESH_INTERVAL_MS)
            if (allows()) refresh()
        }
    }

    companion object {
        private const val INITIAL_BACKOFF_MS = 5_000L
        private const val REFRESH_INTERVAL_MS = 60_000L
        private val DEVICE = Regex("[0-9a-fA-F]{1,16}")
        private val CODE = Regex("[0-9a-fA-F]{32}")
        fun from(context: Context): AndroidEntitlement? =
            (context.applicationContext as? ZedSecureApp)?.entitlement

        fun allowed(context: Context): Boolean =
            !BuildConfig.SUBSCRIPTION_BETA_ENABLED || from(context)?.allows() == true

        fun error(context: Context): String = context.getString(R.string.entitlement_required)

        private fun entitlementExchange(context: Context): (suspend (String?) -> Pair<EntitlementReply, Notice>)? {
            val client = EntitlementWire.origin(BuildConfig.SUBSCRIPTION_BETA_ORIGIN)?.let(::EntitlementHttp) ?: return null
            return { code -> withContext(Dispatchers.IO) { exchange(context, client, code) } }
        }

        private fun exchange(context: Context, client: EntitlementHttp, code: String?): Pair<EntitlementReply, Notice> {
            val token = InstallSecret(context).load()
            if (code != null) {
                return client.post("redeem", token, JsonObject(mapOf("code" to JsonPrimitive(code)))) to Notice.None
            }
            val trialDone = File(context.noBackupFilesDir, "rdx-entitlement-beta.trial-attempted")
            if (trialDone.isFile) return client.post("status", token, JsonObject(emptyMap())) to Notice.None
            val id = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID)
            if (id == null || !DEVICE.matches(id) || id.all { it == '0' }) {
                // No claimed trial on an unidentified device; paid status still works.
                return client.post("status", token, JsonObject(emptyMap())) to Notice.None
            }
            val reply = try {
                client.post("trial", token, JsonObject(mapOf("device_id" to JsonPrimitive(id))))
            } catch (e: EntitlementHttp.Rejected) {
                if (e.code != 409) throw e
                val status = client.post("status", token, JsonObject(emptyMap()))
                trialDone.createNewFile()
                return status to if (status.active) Notice.None else Notice.TrialUsed
            }
            trialDone.createNewFile()
            return reply to Notice.None
        }
    }
}
