package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.domain.model.ConnectionState
import kotlin.concurrent.Volatile
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

object VpnManager {
    data class Status(
        val state: ConnectionState = ConnectionState.Idle,
        val durationSeconds: Int = 0,
        val downloadBps: Long = 0,
        val uploadBps: Long = 0,
        val totalDownload: Long = 0,
        val totalUpload: Long = 0,
        val serverName: String? = null,
        val error: String? = null,
        /** One-line transient note shown while connected (retry status,
         *  peer-fallback note). Cleared by every state transition that
         *  builds a fresh Status; preserved by onMetrics. */
        val notice: String? = null,

        val sessionId: Int = 0,
    )

    private val _status = MutableStateFlow(Status())
    val status: StateFlow<Status> = _status.asStateFlow()

    @Volatile
    var activeSocksPort: Int? = null

    @Volatile
    var deviceVpnProbe: () -> Boolean = { false }

    fun deviceVpnActive(): Boolean = runCatching { deviceVpnProbe() }.getOrDefault(false)

    private val _activeKind = MutableStateFlow<String?>(null)
    val activeKind: StateFlow<String?> = _activeKind.asStateFlow()

    fun setActiveKind(kind: String?) {
        _activeKind.value = kind
    }

    /**
     * 3.8.27-beta.5: kinds whose session is NOT run by ZedVpnService —
     * IKEv2 (Android's built-in provisioned VPN), SSTP (its own service)
     * and Foxy (its own service). A late stop of the previous
     * ZedVpnService session must never clear these: that reset the kind
     * to null under a live IKEv2 session, and the health probe then asked
     * the stopped Xray core ("core instance is nil").
     */
    val EXTERNAL_KINDS: Set<String> = setOf(KIND_IKEV2, KIND_SSTP, KIND_FOXY)

    fun isZedServiceKind(kind: String?): Boolean = kind == null || kind !in EXTERNAL_KINDS

    /**
     * Clears the session only when the stopping engine owns the current
     * kind ([owns] is asked with the live kind; a null kind always
     * clears). Returns false for a stale stop, which leaves the newer
     * session's kind and status untouched.
     */
    fun onDisconnectedFor(owns: (String) -> Boolean, keepError: Boolean = false): Boolean {
        val kind = _activeKind.value
        if (kind != null && !owns(kind)) return false
        onDisconnected(keepError)
        return true
    }

    const val EXTRA_COMMAND = "zed.command"
    const val EXTRA_CONFIG = "zed.config"

    const val EXTRA_CONFIG_PATH = "zed.config.path"
    const val EXTRA_REMARK = "zed.remark"
    const val EXTRA_SOCKS_PORT = "zed.socksPort"
    const val EXTRA_KIND = "zed.kind"

    const val EXTRA_PROXY_ONLY = "zed.proxyOnly"
    const val CMD_START = "start"
    const val CMD_STOP = "stop"

    const val CMD_START_ACTIVE = "start_active"

    const val KIND_XRAY = "xray"
    const val KIND_PSIPHON = "psiphon"

    const val KIND_DNS_TUNNEL = "dns_tunnel"

    const val KIND_MASTERDNS = "master_dns"

    const val KIND_TOR = "tor"

    const val KIND_SSH = "ssh"


    const val KIND_OPENCONNECT = "openconnect"

    const val KIND_IKEV2 = "ikev2"

    const val KIND_CROSS_CHAIN = "cross_chain"

    const val KIND_SINGBOX = "sing_box"

    const val KIND_FOXY = "foxy"

    const val KIND_AETHER = "aether"

    const val KIND_SSTP = "sstp"

    fun onStarting(remark: String) {
        activeSocksPort = null
        _status.value = Status(
            state = ConnectionState.Connecting,
            serverName = remark,
            sessionId = _status.value.sessionId + 1,
        )
    }

    fun onStopping(): Boolean {
        if (_status.value.state == ConnectionState.Idle) return false
        _status.value = _status.value.copy(state = ConnectionState.Disconnecting)
        return true
    }

    fun onConnected(remark: String?, notice: String? = null) {
        _status.value = _status.value.copy(
            state = ConnectionState.Connected,
            serverName = remark ?: _status.value.serverName,
            error = null,
            notice = notice,
        )
    }

    /**
     * Updates the transient connected-state note (monitor retry status,
     * peer-fallback note). Only applies while Connected or Connecting:
     * it must never resurrect a dead session's status.
     */
    fun setNotice(notice: String?) {
        val current = _status.value
        if (current.state != ConnectionState.Connected &&
            current.state != ConnectionState.Connecting
        ) return
        _status.value = current.copy(notice = notice)
    }

    fun onMetrics(durationSeconds: Int, downBps: Long, upBps: Long, totalDown: Long, totalUp: Long) {
        val s = _status.value
        if (s.state != ConnectionState.Connected) return
        _status.value = s.copy(
            durationSeconds = durationSeconds,
            downloadBps = downBps,
            uploadBps = upBps,
            totalDownload = totalDown,
            totalUpload = totalUp,
        )
    }

    fun onError(reason: String) {
        _status.value = Status(
            state = ConnectionState.Error,
            error = reason,
            sessionId = _status.value.sessionId,
        )
    }

    fun onDisconnected(keepError: Boolean = false) {
        activeSocksPort = null
        _activeKind.value = null
        val previous = _status.value
        if (keepError && previous.state == ConnectionState.Error) return
        _status.value = Status(
            state = ConnectionState.Idle,
            serverName = previous.serverName,
            sessionId = previous.sessionId,
        )
    }
}
