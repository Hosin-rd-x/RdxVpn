package dev.cluvex.zedsecure.foxy.vpn.upstream

import android.content.Context
import dev.cluvex.zedsecure.core.XrayController
import dev.cluvex.zedsecure.foxy.data.AppLogger
import dev.cluvex.zedsecure.foxy.data.ControlPlaneHttp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.Libv2ray
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom

private const val TAG = "FoxyRelay"

// Rdx 3.8.25: our own server (rdx-second), VLESS + TLS + Vision on 443. The phone's
// carrier only ever sees this TLS connection; the Foxy edge TLS (SNI *.fastly-masque.net,
// certificate verified by the app) runs end-to-end INSIDE it, so the exit IP is still
// the Foxy/Mozilla exit of the picked country, never our server.
private const val RELAY_ADDRESS = "51.20.171.107"
private const val RELAY_PORT = 443
private const val RELAY_SERVER_NAME = "direct2.hosinrdx.ir"
private const val RELAY_UUID = "7713f32f-7cca-40ca-a1ce-084328c2f2c3"
private const val RELAY_FLOW = "xtls-rprx-vision"

/** How long the quick "is our server reachable at all" probe may take before we give up
 *  on the relay for this connect and dial the edge directly (today's behaviour). */
private const val RELAY_PROBE_TIMEOUT_MS = 4_000

private const val LOOPBACK = "127.0.0.1"

/**
 * A small private Xray instance that exposes a password-protected SOCKS5 port on loopback
 * and forwards every connection through VLESS to our server. The Foxy upstream session uses
 * it as an ordinary upstream SOCKS5 proxy (the same code path as the user-configurable
 * upstream proxy), with the edge hostname resolved on the server side.
 *
 * It uses its OWN core controller, so it never touches [XrayController]'s instance or its
 * shutdown callback (the Xray VPN service).
 */
internal object FoxyRelay {

    private var controller: CoreController? = null
    private var active: UpstreamProxyConfig? = null

    /** Starts the relay (or returns the running one). Null means: not usable right now,
     *  dial the edge directly. Never throws. */
    suspend fun start(context: Context): UpstreamProxyConfig? = withContext(Dispatchers.IO) {
        runCatching { startLocked(context.applicationContext) }
            .onFailure { AppLogger.w(TAG, "relay could not start; the edge will be dialed directly", it) }
            .getOrNull()
    }

    @Synchronized
    private fun startLocked(appContext: Context): UpstreamProxyConfig? {
        val running = active
        if (running != null && controller?.isRunning == true) {
            AppLogger.i(TAG, "relay already running on $LOOPBACK:${running.port}; reusing it")
            return running
        }
        stopLocked()

        val probeStartedAt = System.currentTimeMillis()
        val reachable = runCatching {
            Socket().use { socket ->
                ControlPlaneHttp.socketProtector?.invoke(socket)
                socket.connect(InetSocketAddress(RELAY_ADDRESS, RELAY_PORT), RELAY_PROBE_TIMEOUT_MS)
            }
        }
        if (reachable.isFailure) {
            AppLogger.w(
                TAG,
                "our relay server is not reachable right now (${reachable.exceptionOrNull()?.message}); " +
                    "dialing the edge directly",
            )
            return null
        }
        AppLogger.i(TAG, "relay server reachable in ${System.currentTimeMillis() - probeStartedAt}ms")

        XrayController.init(appContext)

        val port = ServerSocket(0, 1, InetAddress.getByName(LOOPBACK)).use { it.localPort }
        val user = randomToken(12)
        val pass = randomToken(24)

        val core = Libv2ray.newCoreController(object : CoreCallbackHandler {
            override fun onEmitStatus(status: Long, message: String?): Long = 0
            override fun startup(): Long = 0
            override fun shutdown(): Long = 0
        })
        try {
            core.startLoop(buildConfig(port, user, pass), 0)
        } catch (e: Exception) {
            AppLogger.w(TAG, "relay core failed to start", e)
            runCatching { core.stopLoop() }
            return null
        }
        if (!core.isRunning) {
            AppLogger.w(TAG, "relay core is not running after start")
            return null
        }
        controller = core
        val config = UpstreamProxyConfig(
            type = UpstreamProxyConfig.Type.SOCKS5,
            host = LOOPBACK,
            port = port,
            username = user,
            password = pass,
        )
        active = config
        AppLogger.i(TAG, "relay up: loopback SOCKS5 port $port -> VLESS $RELAY_SERVER_NAME:$RELAY_PORT")
        return config
    }

    @Synchronized
    fun stop() {
        stopLocked()
    }

    private fun stopLocked() {
        val core = controller
        controller = null
        val wasActive = active != null
        active = null
        if (core != null) {
            runCatching { if (core.isRunning) core.stopLoop() }
                .onFailure { AppLogger.w(TAG, "error stopping the relay core", it) }
        }
        if (wasActive) AppLogger.i(TAG, "relay stopped")
    }

    private fun buildConfig(port: Int, user: String, pass: String): String {
        val inbound = JSONObject()
            .put("tag", "foxy-relay-in")
            .put("listen", LOOPBACK)
            .put("port", port)
            .put("protocol", "socks")
            .put(
                "settings",
                JSONObject()
                    .put("auth", "password")
                    .put("accounts", JSONArray().put(JSONObject().put("user", user).put("pass", pass)))
                    .put("udp", false),
            )
        val outbound = JSONObject()
            .put("tag", "foxy-relay-out")
            .put("protocol", "vless")
            .put(
                "settings",
                JSONObject().put(
                    "vnext",
                    JSONArray().put(
                        JSONObject()
                            .put("address", RELAY_ADDRESS)
                            .put("port", RELAY_PORT)
                            .put(
                                "users",
                                JSONArray().put(
                                    JSONObject()
                                        .put("id", RELAY_UUID)
                                        .put("encryption", "none")
                                        .put("flow", RELAY_FLOW),
                                ),
                            ),
                    ),
                ),
            )
            .put(
                "streamSettings",
                JSONObject()
                    .put("network", "tcp")
                    .put("security", "tls")
                    .put(
                        "tlsSettings",
                        JSONObject()
                            .put("serverName", RELAY_SERVER_NAME)
                            .put("fingerprint", "chrome")
                            .put("alpn", JSONArray().put("h2").put("http/1.1")),
                    ),
            )
        return JSONObject()
            .put("log", JSONObject().put("loglevel", "warning"))
            .put("inbounds", JSONArray().put(inbound))
            .put("outbounds", JSONArray().put(outbound))
            .toString()
    }

    private val random = SecureRandom()

    private fun randomToken(length: Int): String {
        val alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        return buildString(length) { repeat(length) { append(alphabet[random.nextInt(alphabet.length)]) } }
    }
}
