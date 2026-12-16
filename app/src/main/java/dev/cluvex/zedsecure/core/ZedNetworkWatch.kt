package dev.cluvex.zedsecure.core

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import dev.cluvex.zedsecure.core.AppLog as Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import dev.cluvex.zedsecure.data.settings.SettingsRepository
import dev.cluvex.zedsecure.domain.config.RoutingMigration

internal const val NETWORK_SETTLE_MS = 1_500L

internal fun underlyingChanged(previous: Any?, current: Any): Boolean = previous != null && previous != current

internal class ZedNetworkWatch(
    private val context: Context,
    private val scope: CoroutineScope,
    private val rebuildForNetworkChange: () -> Unit,
    private val rebuildForNetworkType: (String) -> Unit,
) {
    private var networkTypeWatch: ConnectivityManager.NetworkCallback? = null
    private var underlyingWatch: ConnectivityManager.NetworkCallback? = null
    @Volatile private var underlyingNetwork: Network? = null
    private var underlyingJob: Job? = null
    private var networkTypeJob: Job? = null
    @Volatile var builtNetworkType: String? = null

    fun cancelPendingTypeChange() { networkTypeJob?.cancel() }
    fun cancelPendingNetworkChange() { underlyingJob?.cancel() }

    fun stop() {
        stopNetworkTypeWatch()
        stopUnderlyingWatch()
    }

    fun watchUnderlyingNetwork(kind: String) {
        if (underlyingWatch != null || kind != VpnManager.KIND_XRAY) return
        if (!SettingsRepository(context).settings.value.reconnectOnNetworkChange) return
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        underlyingNetwork = null
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val previous = underlyingNetwork
                underlyingNetwork = network
                if (!underlyingChanged(previous, network)) return
                underlyingJob?.cancel()
                underlyingJob = scope.launch {
                    delay(NETWORK_SETTLE_MS)
                    rebuildForNetworkChange()
                }
            }
        }
        runCatching { cm.registerDefaultNetworkCallback(callback) }
            .onSuccess { underlyingWatch = callback }
            .onFailure { Log.w("ZedVpnService", "network change watch unavailable", it) }
    }

    private fun stopUnderlyingWatch() {
        underlyingJob?.cancel()
        underlyingJob = null
        underlyingWatch?.let { cb ->
            runCatching { context.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        underlyingWatch = null
        underlyingNetwork = null
    }

    fun watchNetworkType(kind: String, autoSelectSession: Boolean) {
        if (networkTypeWatch != null || kind != VpnManager.KIND_XRAY || autoSelectSession) return
        val settings = SettingsRepository(context).settings.value
        val dependent = RoutingMigration.effectiveRulesets(settings)
            .any { it.enabled && it.networkType.isNotEmpty() }
        if (!dependent) return
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        builtNetworkType = NetworkKind.current(context)
        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
                val type = NetworkKind.of(caps) ?: return
                if (type == builtNetworkType) return
                networkTypeJob?.cancel()
                networkTypeJob = scope.launch {
                    delay(NETWORK_SETTLE_MS)
                    rebuildForNetworkType(type)
                }
            }
        }
        runCatching { cm.registerDefaultNetworkCallback(callback) }
            .onSuccess { networkTypeWatch = callback }
            .onFailure { Log.w("ZedVpnService", "network type watch unavailable", it) }
    }

    private fun stopNetworkTypeWatch() {
        networkTypeJob?.cancel()
        networkTypeJob = null
        networkTypeWatch?.let { cb ->
            runCatching { context.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb) }
        }
        networkTypeWatch = null
    }
}
