package dev.cluvex.zedsecure.entitlement

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import dev.cluvex.zedsecure.BuildConfig

/** Best-effort Android wakeup backstop; inexact on devices without exact-alarm access. */
class LeaseExpiryReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (BuildConfig.SUBSCRIPTION_BETA_ENABLED) AndroidEntitlement.from(context)?.enforceExpiry()
    }

    companion object {
        internal fun schedule(context: Context, endMs: Long?) {
            runCatching {
                val alarms = context.getSystemService(AlarmManager::class.java) ?: return
                val pending = PendingIntent.getBroadcast(
                    context, 0, Intent(context, LeaseExpiryReceiver::class.java), PendingIntent.FLAG_IMMUTABLE,
                )
                when {
                    endMs == null -> alarms.cancel(pending)
                    Build.VERSION.SDK_INT < 31 || alarms.canScheduleExactAlarms() ->
                        alarms.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, endMs, pending)
                    else -> alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, endMs, pending)
                }
            }
        }
    }
}
