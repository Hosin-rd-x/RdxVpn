package dev.cluvex.zedsecure.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkRequest
import android.net.NetworkCapabilities
import dev.cluvex.zedsecure.core.AppLog as Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

internal class ReconnectBackoff {
    var currentMs = FIRST_MS
        private set

    fun reset() { currentMs = FIRST_MS }

    fun advance() { currentMs = (currentMs * 2).coerceAtMost(MAX_MS) }

    private companion object {
        const val FIRST_MS = 3_000L
        const val MAX_MS = 60_000L
    }
}

internal fun waitForNetwork(watching: Boolean, empty: Boolean): Boolean = watching && empty

internal class ZedReconnect(
    private val context: Context,
    private val scope: CoroutineScope,
    private val canRetry: () -> Boolean,
    private val retryFromHold: () -> Unit,
) {
    private val backoff = ReconnectBackoff()
    private var holdWatch: ConnectivityManager.NetworkCallback? = null
    private val holdNetworks = java.util.Collections.synchronizedSet(HashSet<Network>())
    private var retryJob: Job? = null

    fun onConnected() {
        stop()
        backoff.reset()
    }

    fun onHold() {
        watchForNetwork()
        scheduleRetry(backoff.currentMs)
        backoff.advance()
    }

    fun waitingForNetwork() = waitForNetwork(holdWatch != null, holdNetworks.isEmpty())

    private fun watchForNetwork() {
        if (holdWatch != null) return
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val fresh = holdNetworks.add(network)
                if (fresh) networkCameBack()
            }

            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) && holdNetworks.add(network)) {
                    networkCameBack()
                }
            }

            override fun onLost(network: Network) {
                holdNetworks.remove(network)
            }
        }
        holdNetworks.clear()
        runCatching { cm.registerNetworkCallback(request, callback) }
            .onSuccess { holdWatch = callback }
            .onFailure { Log.w("ZedVpnService", "kill-switch network watch unavailable", it) }
    }

    private fun networkCameBack() {
        if (!canRetry()) return
        backoff.reset()
        scheduleRetry(NETWORK_SETTLE_MS)
    }

    fun stop() {
        retryJob?.cancel()
        retryJob = null
        holdWatch?.let { cb ->
            runCatching { context.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        holdWatch = null
        holdNetworks.clear()
    }

    private fun scheduleRetry(delayMs: Long) {
        retryJob?.cancel()
        retryJob = scope.launch {
            delay(delayMs)
            retryFromHold()
        }
    }
}
