package dev.cluvex.zedsecure.data.net

import dev.cluvex.zedsecure.domain.config.RdxWgException
import dev.cluvex.zedsecure.domain.config.RdxWgLink
import dev.cluvex.zedsecure.platform.KeyValueStore
import dev.cluvex.zedsecure.platform.httpJson
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID

/**
 * Rdx 3.8.27 beta: registers this install's own WireGuard key with an RDX server
 * (see [RdxWgLink]) and returns a ready `wireguard://` link for the existing core.
 */
object RdxWgRegistrar {
    /** Shared registration token of the RDX servers' /wg/register service. */
    internal const val TOKEN = RDX_WG_TOKEN

    private const val KEY_PRIVATE = "rdxwg_device_private_key"
    private const val KEY_DEVICE_ID = "rdxwg_device_id"

    private const val CONNECT_TIMEOUT_MS = 8_000
    private const val READ_TIMEOUT_MS = 12_000

    /** Base64 private and public key of a fresh X25519 (WireGuard) key pair. */
    fun generateKeyPair(random: SecureRandom = SecureRandom()): Pair<String, String> {
        val priv = X25519PrivateKeyParameters(random)
        val b64 = Base64.getEncoder()
        return b64.encodeToString(priv.encoded) to b64.encodeToString(priv.generatePublicKey().encoded)
    }

    /** Public key for a base64 WireGuard private key. */
    fun publicKeyOf(privateKeyB64: String): String {
        val raw = Base64.getDecoder().decode(privateKeyB64.trim())
        require(raw.size == 32) { "bad key length" }
        return Base64.getEncoder().encodeToString(X25519PrivateKeyParameters(raw, 0).generatePublicKey().encoded)
    }

    /** This install's private key, made once and kept. */
    fun devicePrivateKey(store: KeyValueStore): String {
        store.getString(KEY_PRIVATE)?.takeIf { it.isNotBlank() }?.let { return it }
        val (priv, _) = runCatching { generateKeyPair() }
            .getOrElse { throw RdxWgException(RdxWgException.Kind.KeyFailure, it.message) }
        store.putString(KEY_PRIVATE, priv)
        return priv
    }

    /** Stable install id, made once and kept. */
    fun deviceId(store: KeyValueStore): String {
        store.getString(KEY_DEVICE_ID)?.takeIf { it.isNotBlank() }?.let { return it }
        val id = UUID.randomUUID().toString()
        store.putString(KEY_DEVICE_ID, id)
        return id
    }

    fun requestBody(pubkey: String, deviceId: String): String =
        buildJsonObject {
            put("pubkey", pubkey)
            put("device_id", deviceId)
        }.toString()

    /**
     * Returns the cached wireguard:// link for [link], registering first when there
     * is none (or when [forceRefresh]). Throws [RdxWgException] with a Persian message.
     */
    suspend fun ensure(
        link: String,
        forceRefresh: Boolean = false,
        post: suspend (url: String, headers: Map<String, String>, body: String) -> Pair<Int, String> = ::defaultPost,
    ): String {
        val store = RdxWgLink.store ?: throw RdxWgException(RdxWgException.Kind.KeyFailure, "no store")
        val parsed = RdxWgLink.parse(link)
        if (!forceRefresh) RdxWgLink.cachedWireguardLink(parsed)?.let { return it }
        val priv = devicePrivateKey(store)
        val pub = runCatching { publicKeyOf(priv) }
            .getOrElse { throw RdxWgException(RdxWgException.Kind.KeyFailure, it.message) }
        val (code, body) = try {
            post(
                parsed.registerUrl,
                mapOf("Content-Type" to "application/json", "X-RDX-Token" to TOKEN),
                requestBody(pub, deviceId(store)),
            )
        } catch (e: RdxWgException) {
            throw e
        } catch (e: Exception) {
            throw RdxWgException(RdxWgException.Kind.Unreachable, e.message)
        }
        if (code !in 200..299) throw RdxWgException(RdxWgException.Kind.Rejected, "HTTP $code")
        val response = RdxWgLink.parseResponse(body)
        val wg = RdxWgLink.toWireguardLink(parsed, priv, response)
        RdxWgLink.cacheWireguardLink(parsed, wg)
        return wg
    }

    private suspend fun defaultPost(url: String, headers: Map<String, String>, body: String): Pair<Int, String> {
        val r = httpJson("POST", url, headers, body, CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS)
        return r.code to r.body
    }
}
