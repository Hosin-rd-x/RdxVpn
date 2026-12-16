package dev.cluvex.zedsecure.entitlement

import java.io.IOException
import java.net.Proxy
import java.net.ProtocolException
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLException
import kotlinx.serialization.json.JsonObject
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

internal class EntitlementHttp(private val origin: String) {
    private val http = OkHttpClient.Builder()
        .followRedirects(false)
        .followSslRedirects(false)
        .retryOnConnectionFailure(false)
        .proxy(Proxy.NO_PROXY)
        .callTimeout(10, TimeUnit.SECONDS)
        .build()

    fun post(endpoint: String, token: String, json: JsonObject): EntitlementReply {
        val request = Request.Builder()
            .url("$origin/v1/$endpoint")
            .header("Authorization", "Bearer $token")
            .header("Accept", "application/json")
            .post(json.toString().toRequestBody("application/json".toMediaType()))
            .build()
        try {
            return http.newCall(request).execute().use { response ->
                if (!response.isSuccessful) throw Rejected(response.code)
                val source = response.body?.source() ?: throw ProtocolException()
                if (source.request(4097)) throw ProtocolException()
                EntitlementWire.parse(source.readUtf8()) ?: throw ProtocolException()
            }
        } catch (e: IOException) {
            if (e is Rejected || e is ProtocolException || e is SSLException) throw e
            throw TransportFailure(e)
        }
    }

    class Rejected(val code: Int) : IOException()
    class TransportFailure(cause: IOException) : IOException(cause)
}
