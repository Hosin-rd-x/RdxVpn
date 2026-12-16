package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.entitlement.AndroidEntitlement
import android.content.Context
import android.content.Intent
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.domain.config.SstpProfile
import kittoku.osc.DEFAULT_PREFS_NAME
import kittoku.osc.preference.OscPrefKey
import kittoku.osc.preference.accessor.getStringPrefValue
import kittoku.osc.preference.accessor.setBooleanPrefValue
import kittoku.osc.preference.accessor.setIntPrefValue
import kittoku.osc.preference.accessor.setStringPrefValue
import kittoku.osc.preference.importProfile
import kittoku.osc.service.SstpVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Hands a profile to the vendored Open-SSTP engine (kittoku.osc, MIT) and
 * watches it: the engine owns the tunnel, we own the connection status.
 * Both sides read and write the very same preferences file.
 */
object SstpBridge {
    private const val ACTION_CONNECT = "kittoku.osc.connect"
    private const val ACTION_DISCONNECT = "kittoku.osc.disconnect"

    private const val CONNECT_TIMEOUT_MS = 45_000L
    private const val POLL_MS = 500L
    private const val POLL_MS_CONNECTED = 2_000L

    /** Writes the profile (seeding every engine default) and asks to connect. */
    fun start(context: Context, profile: SstpProfile) {
        if (!AndroidEntitlement.allowed(context)) return
        val app = context.applicationContext
        val prefs = app.getSharedPreferences(DEFAULT_PREFS_NAME, Context.MODE_PRIVATE)

        importProfile(null, prefs)
        setStringPrefValue(profile.server, OscPrefKey.HOME_HOSTNAME, prefs)
        setStringPrefValue(profile.username, OscPrefKey.HOME_USERNAME, prefs)
        setStringPrefValue(profile.password, OscPrefKey.HOME_PASSWORD, prefs)
        setIntPrefValue(profile.port, OscPrefKey.SSL_PORT, prefs)
        if (profile.sni.isNotBlank()) {
            setStringPrefValue(profile.sni, OscPrefKey.SSL_CUSTOM_SNI, prefs)
            setBooleanPrefValue(true, OscPrefKey.SSL_DO_USE_CUSTOM_SNI, prefs)
        }

        VpnManager.setActiveKind(VpnManager.KIND_SSTP)
        app.startService(
            Intent(app, SstpVpnService::class.java).setAction(ACTION_CONNECT),
        )
    }

    fun stop(context: Context) {
        val app = context.applicationContext
        runCatching {
            app.startService(
                Intent(app, SstpVpnService::class.java).setAction(ACTION_DISCONNECT),
            )
        }
    }

    /** The engine writes a non-empty status block once PPP is up. */
    fun status(context: Context): String = runCatching {
        val prefs = context.applicationContext
            .getSharedPreferences(DEFAULT_PREFS_NAME, Context.MODE_PRIVATE)
        getStringPrefValue(OscPrefKey.HOME_STATUS, prefs)
    }.getOrDefault("")

    /** Follows the engine until it reports up, drops, or runs out of time. */
    fun watch(scope: CoroutineScope, context: Context, remark: String) {
        scope.launch {
            var up = false
            val deadline = now() + CONNECT_TIMEOUT_MS
            var startedAt = 0L
            var tickedAt = 0L
            var seenDown = 0L
            var seenUp = 0L

            while (AndroidEntitlement.allowed(context)) {
                val status = status(context)

                if (!up && status.isNotBlank()) {
                    up = true
                    startedAt = now()
                    tickedAt = 0L
                    seenDown = 0L
                    seenUp = 0L
                    SstpTraffic.reset()
                    VpnManager.onConnected(remark)
                } else if (up && status.isBlank()) {
                    VpnManager.onDisconnectedFor({ it == VpnManager.KIND_SSTP })
                    return@launch
                }

                // The engine owns the tunnel, so the counters it bumps are the
                // only source the home screen can draw from.
                if (up) {
                    val stamp = now()
                    val down = SstpTraffic.down.get()
                    val sent = SstpTraffic.up.get()

                    if (tickedAt > 0L) {
                        val seconds = (stamp - tickedAt).coerceAtLeast(1L) / 1000.0
                        VpnManager.onMetrics(
                            durationSeconds = ((stamp - startedAt) / 1000L).toInt(),
                            downBps = ((down - seenDown) / seconds).toLong(),
                            upBps = ((sent - seenUp) / seconds).toLong(),
                            totalDown = down,
                            totalUp = sent,
                        )
                    }

                    tickedAt = stamp
                    seenDown = down
                    seenUp = sent
                }

                if (!up && now() > deadline) {
                    stop(context)
                    VpnManager.onError(context.getString(R.string.sstp_timeout))
                    return@launch
                }

                delay(if (up) POLL_MS_CONNECTED else POLL_MS)
            }
        }
    }

    private fun now(): Long = System.currentTimeMillis()
}
