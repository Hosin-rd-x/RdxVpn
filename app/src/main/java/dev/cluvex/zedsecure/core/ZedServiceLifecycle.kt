package dev.cluvex.zedsecure.core

import android.os.Looper
import android.os.ParcelFileDescriptor
import java.util.concurrent.atomic.AtomicBoolean

internal fun shouldForeground(command: String?, systemStart: Boolean, alwaysOnRestart: Boolean): Boolean =
    command == VpnManager.CMD_START || command == VpnManager.CMD_START_ACTIVE || systemStart || alwaysOnRestart

/** Keep main-thread teardown asynchronous, but finish synchronously on worker threads. */
internal class ZedServiceLifecycle(
    private val stopEngines: () -> Unit,
    private val stopSelf: () -> Unit,
) {
    private val tearingDown = AtomicBoolean(false)

    fun tearDown(tunToClose: ParcelFileDescriptor?) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            stopEngines()
            runCatching { tunToClose?.close() }
            stopSelf()
            return
        }
        if (!tearingDown.compareAndSet(false, true)) return

        Thread({
            runCatching { stopEngines() }
            runCatching { tunToClose?.close() }
            tearingDown.set(false)
            stopSelf()
        }, "zed-teardown").apply { isDaemon = false }.start()
    }
}
