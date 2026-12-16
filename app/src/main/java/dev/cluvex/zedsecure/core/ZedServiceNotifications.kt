package dev.cluvex.zedsecure.core

import android.app.Notification
import android.app.NotificationManager
import android.app.Service
import android.content.pm.ServiceInfo
import android.os.Build

internal fun notificationProtocolLabel(
    kind: String,
    proxyOnly: Boolean,
    crossInnerKind: String?,
    crossOuterKind: String?,
): String = when (kind) {
    VpnManager.KIND_PSIPHON -> "Psiphon"
    VpnManager.KIND_DNS_TUNNEL -> "DNS"
    VpnManager.KIND_MASTERDNS -> "MasterDNS"
    VpnManager.KIND_TOR -> "Tor"
    VpnManager.KIND_SSH -> "SSH"
    VpnManager.KIND_OPENCONNECT -> "OpenConnect"
    VpnManager.KIND_SINGBOX -> "sing-box"
    VpnManager.KIND_IKEV2 -> "IKEv2"
    VpnManager.KIND_AETHER -> "Aether"

    VpnManager.KIND_CROSS_CHAIN ->
        "${engineLabel(crossInnerKind)} → ${engineLabel(crossOuterKind)}"
    else -> if (proxyOnly) "Xray · Proxy" else "Xray"
}

private fun engineLabel(k: String?): String = when (k) {
    VpnManager.KIND_PSIPHON -> "Psiphon"
    VpnManager.KIND_DNS_TUNNEL -> "DNS"
    VpnManager.KIND_MASTERDNS -> "MasterDNS"
    VpnManager.KIND_TOR -> "Tor"
    VpnManager.KIND_SSH -> "SSH"
    else -> "Xray"
}

internal class ZedServiceNotifications(private val service: Service) {
    // Ignore updates after the final stop, including callbacks already in flight.
    @Volatile private var notificationLive = false

    fun silence() { notificationLive = false }

    fun cancel() {
        runCatching {
            service.getSystemService(NotificationManager::class.java)?.cancel(VpnNotifications.NOTIFICATION_ID)
        }
    }

    fun startInForeground(notification: Notification) {
        notificationLive = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            service.startForeground(VpnNotifications.NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            service.startForeground(VpnNotifications.NOTIFICATION_ID, notification)
        }
    }

    fun post(notification: Notification) {
        if (!notificationLive) return
        service.getSystemService(NotificationManager::class.java)?.notify(VpnNotifications.NOTIFICATION_ID, notification)
    }
}
