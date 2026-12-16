package dev.cluvex.zedsecure.entitlement

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent

/** Application.onCreate performs the migration before this package-replaced broadcast is delivered. */
class BetaUpgradeReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) = Unit
}