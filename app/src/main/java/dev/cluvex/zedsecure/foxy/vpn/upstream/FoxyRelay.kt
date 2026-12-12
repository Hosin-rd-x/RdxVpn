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

// Rdx 3.8.25: our own server, VLESS + TLS + Vision. The phone's carrier only ever sees this
// TLS connection; the Foxy edge TLS (SNI *.fastly-masque.net, certificate verified by the app)
// runs end-to-end INSIDE it, so the exit IP is still the Foxy/Mozilla exit of the picked
// country, never our server.
// Rdx 3.8.27 beta: several relays (shared FoxyRelays.ALL). All are probed at once, the fastest
// is used, and the rest are kept, fastest first, as fallbacks before dialing the edge directly.
private val RELAY_UUID = dev.cluvex.zedsecure.data.net.FoxyRelays.UUID
private val RELAY_FLOW = dev.cluvex.zedsecure.data.net.FoxyRelays.FLOW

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

        val ranked = probeAllRelays()
        if (ranked.isEmpty()) {
            AppLogger.w(TAG, "none of our relay servers is reachable right now; dialing the edge directly")
            return null
        }
        AppLogger.i(TAG, "relays reachable: " + ranked.joinToString { "${it.first.name} ${it.second}ms" })
        fallbacks = ranked.drop(1).map { it.first }.toMutableList()
        relay = ranked.first().first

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
            core.startLoop(buildConfig(port, user, pass, relay!!), 0)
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
        creds = Triple(port, user, pass)
        AppLogger.i(TAG, "relay up: loopback SOCKS5 port $port -> VLESS ${relay?.sni}:${relay?.port}")
        return config
    }

    private var relay: dev.cluvex.zedsecure.data.net.FoxyRelays.Relay? = null
    private var fallbacks: MutableList<dev.cluvex.zedsecure.data.net.FoxyRelays.Relay> = mutableListOf()
    private var creds: Triple<Int, String, String>? = null

    /** Name of the relay in use, for logs. */
    val currentRelayName: String? get() = relay?.name

    private fun probeAllRelays(): List<Pair<dev.cluvex.zedsecure.data.net.FoxyRelays.Relay, Long>> =
        kotlinx.coroutines.runBlocking(Dispatchers.IO) {
            dev.cluvex.zedsecure.data.net.FoxyRelays.race { r ->
                val started = System.currentTimeMillis()
                Socket().use { socket ->
                    ControlPlaneHttp.socketProtector?.invoke(socket)
                    socket.connect(InetSocketAddress(r.address, r.port), RELAY_PROBE_TIMEOUT_MS)
                }
                (System.currentTimeMillis() - started).coerceAtLeast(1)
            }
        }

    /**
     * Moves the running relay to the next fastest server, keeping the same loopback port
     * and credentials so the session's proxy config stays valid. False when no relay is
     * left (the caller then dials the edge directly).
     */
    @Synchronized
    fun failover(): Boolean {
        val c = creds ?: return false
        if (active == null) return false
        while (fallbacks.isNotEmpty()) {
            val next = fallbacks.removeAt(0)
            runCatching { controller?.let { if (it.isRunning) it.stopLoop() } }
            val core = Libv2ray.newCoreController(object : CoreCallbackHandler {
                override fun onEmitStatus(status: Long, message: String?): Long = 0
                override fun startup(): Long = 0
                override fun shutdown(): Long = 0
            })
            val ok = runCatching { core.startLoop(buildConfig(c.first, c.second, c.third, next), 0) }.isSuccess && core.isRunning
            if (ok) {
                controller = core
                AppLogger.w(TAG, "relay ${relay?.name} kept failing; switched to ${next.name} (${next.sni}:${next.port})")
                relay = next
                return true
            }
            runCatching { core.stopLoop() }
            AppLogger.w(TAG, "relay ${next.name} failed to start; trying the next one")
        }
        return false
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
        creds = null
        relay = null
        fallbacks = mutableListOf()
        if (core != null) {
            runCatching { if (core.isRunning) core.stopLoop() }
                .onFailure { AppLogger.w(TAG, "error stopping the relay core", it) }
        }
        if (wasActive) AppLogger.i(TAG, "relay stopped")
    }

    private fun buildConfig(port: Int, user: String, pass: String, relay: dev.cluvex.zedsecure.data.net.FoxyRelays.Relay): String {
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
                            .put("address", relay.address)
                            .put("port", relay.port)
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
                            .put("serverName", relay.sni)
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
