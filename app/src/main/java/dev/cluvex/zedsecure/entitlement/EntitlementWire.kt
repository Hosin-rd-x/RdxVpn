package dev.cluvex.zedsecure.entitlement

import java.net.URI
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.longOrNull

internal object EntitlementWire {
    fun origin(config: String): String? = runCatching {
        val uri = URI(config)
        if (uri.scheme != "https" || uri.host.isNullOrEmpty() || uri.rawUserInfo != null ||
            uri.rawQuery != null || uri.rawFragment != null || uri.port !in -1..65535 || uri.port == 0 ||
            uri.rawPath !in listOf("", "/")
        ) return null
        uri.toASCIIString().trimEnd('/')
    }.getOrNull()

    fun parse(body: String): EntitlementReply? = runCatching {
        val json = Json.parseToJsonElement(body) as? JsonObject ?: return null
        fun scalar(name: String) = (json[name] as? JsonPrimitive)?.takeUnless { it.isString }
        val active = scalar("active")?.booleanOrNull ?: return null
        val expiry = scalar("expires_at")?.longOrNull?.takeIf { it >= 0 } ?: return null
        val time = scalar("server_time")?.longOrNull?.takeIf { it > 0 } ?: return null
        if (active != (expiry > time)) return null
        EntitlementReply(active, expiry, time)
    }.getOrNull()
}
