package dev.cluvex.zedsecure.core

import dev.cluvex.zedsecure.entitlement.AndroidEntitlement
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Ikev2VpnProfile
import android.net.InetAddresses
import android.net.VpnProfileState
import android.net.ipsec.ike.IkeFqdnIdentification
import android.net.ipsec.ike.IkeIpv4AddrIdentification
import android.net.ipsec.ike.IkeIpv6AddrIdentification
import android.net.ipsec.ike.IkeRfc822AddrIdentification
import android.net.eap.EapSessionConfig
import android.net.ipsec.ike.IkeSessionParams
import android.net.ipsec.ike.IkeTunnelConnectionParams
import android.net.ipsec.ike.TunnelModeChildSessionParams
import android.os.Build
import android.security.KeyChain
import dev.cluvex.zedsecure.core.AppLog as Log
import androidx.annotation.RequiresApi
import dev.cluvex.zedsecure.BuildConfig
import dev.cluvex.zedsecure.R
import dev.cluvex.zedsecure.core.LogBus
import dev.cluvex.zedsecure.domain.config.Ikev2Auth
import dev.cluvex.zedsecure.domain.config.Ikev2Profile
import java.io.ByteArrayInputStream
import java.net.Inet4Address
import java.net.Inet6Address
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPrivateKey
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

object Ikev2Controller {
    private const val TAG = "Ikev2Controller"

    private const val CONNECT_TIMEOUT_MS = 45_000L

    private const val POLL_INTERVAL_MS = 750L

    @Volatile
    private var activeRemark: String? = null
    private val platformLock = Any()
    private var entitlementWatch: Job? = null

    val isActive: Boolean get() = activeRemark != null

    fun isSupported(context: Context): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_IPSEC_TUNNELS)

    val isSupportedSdk: Boolean get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R

    @RequiresApi(Build.VERSION_CODES.R)
    @Throws(Ikev2Exception::class)
    fun provision(context: Context, profile: Ikev2Profile): Intent? {
        // A platform session can outlive this app; there is no local hard-cutoff API.
        if (BuildConfig.SUBSCRIPTION_BETA_ENABLED) throw Ikev2Exception(R.string.ikev2_subscription_beta_unavailable)
        check(Build.VERSION.SDK_INT < Build.VERSION_CODES.R || !isMainThread()) {
            "Ikev2Controller.provision must run off the main thread (KeyChain is @WorkerThread)"
        }
        val vpnManager = context.getSystemService(android.net.VpnManager::class.java)
            ?: throw Ikev2Exception(R.string.ikev2_vpn_manager_unavailable)
        if (!AndroidEntitlement.allowed(context)) throw Ikev2Exception(R.string.entitlement_required)
        val materials = materials(context, profile)
        val secretMissing = when (materials.auth) {
            Ikev2Auth.EAP_MSCHAPV2 -> profile.password.isNotBlank() && profile.plainPassword().isEmpty()
            Ikev2Auth.PSK -> profile.psk.isNotBlank() && profile.plainPsk().isEmpty()
            else -> false
        }
        if (secretMissing) throw Ikev2Exception(R.string.ikev2_secret_unreadable)

        buildAdvanced(profile, materials)?.let { advanced ->
            try {
                return provisionOne(context, vpnManager, advanced, "advanced")
            } catch (e: SecurityException) {
                throw Ikev2Exception(R.string.ikev2_blocked_by_always_on, e)
            } catch (e: Exception) {
                note("platform refused the advanced profile; falling back to its own proposals", e)
            }
        }

        val simple = buildSimple(profile, materials)
        return try {
            provisionOne(context, vpnManager, simple, "simple")
        } catch (e: SecurityException) {
            throw Ikev2Exception(R.string.ikev2_blocked_by_always_on, e)
        }
    }

    private fun provisionOne(
        context: Context,
        vpnManager: android.net.VpnManager,
        built: Ikev2VpnProfile,
        label: String,
    ): Intent? {
        val consent = synchronized(platformLock) {
            if (!AndroidEntitlement.allowed(context)) throw Ikev2Exception(R.string.entitlement_required)
            observeEntitlement(context)
            vpnManager.provisionVpnProfile(built)
        }
        note("provisioned ($label); consent " + if (consent != null) "required" else "already granted")
        return consent
    }

    internal fun note(message: String, error: Throwable? = null) {
        if (error != null) Log.e(TAG, message, error) else Log.i(TAG, message)
        LogBus.append((if (error != null) "E/IKEv2 " else "I/IKEv2 ") + message +
            (error?.let { ": ${it::class.java.simpleName}: ${it.message}" } ?: ""))
    }

    private fun isMainThread(): Boolean =
        android.os.Looper.myLooper() == android.os.Looper.getMainLooper()

    @RequiresApi(Build.VERSION_CODES.R)
    fun startProvisioned(context: Context, remark: String) {
        if (BuildConfig.SUBSCRIPTION_BETA_ENABLED) {
            stop(context)
            VpnManager.onError(context.getString(R.string.ikev2_subscription_beta_unavailable))
            return
        }
        val vpnManager = context.getSystemService(android.net.VpnManager::class.java) ?: run {
            VpnManager.onError(context.getString(R.string.ikev2_vpn_manager_unavailable)); return
        }
        try {
            synchronized(platformLock) {
                if (!AndroidEntitlement.allowed(context)) {
                    stop(context)
                    return
                }
                observeEntitlement(context)
                // Claim before platform start, so late teardown from the previous engine can't clear it.
                activeRemark = remark
                VpnManager.setActiveKind(VpnManager.KIND_IKEV2)
                note("starting provisioned session for $remark")
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    vpnManager.startProvisionedVpnProfileSession()
                } else {
                    @Suppress("DEPRECATION")
                    vpnManager.startProvisionedVpnProfile()
                }
            }
        } catch (e: SecurityException) {
            fail(context, context.getString(R.string.ikev2_blocked_by_always_on), e)
            return
        } catch (e: Exception) {
            fail(context, e.message ?: context.getString(R.string.ikev2_failed_generic), e)
            return
        }

        if (AndroidEntitlement.allowed(context)) awaitConnected(context, remark)
    }

    private fun awaitConnected(context: Context, remark: String) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            if (activeRemark == remark && AndroidEntitlement.allowed(context)) {
                VpnManager.onConnected(remark).also { startMetrics() }
            }
            return
        }
        val deadline = System.currentTimeMillis() + CONNECT_TIMEOUT_MS
        var lastLogged: Int? = -99
        while (System.currentTimeMillis() < deadline) {
            if (activeRemark != remark || !AndroidEntitlement.allowed(context)) return
            val st = currentState(context)
            // 3.8.27-beta.2: every state change goes to the shared log, so a
            // stuck handshake is visible in an uploaded log (it was silent).
            if (st != lastLogged) {
                note("platform state: ${stateName(st)}")
                lastLogged = st
            }
            when (st) {
                VpnProfileState.STATE_CONNECTED -> {
                    note("platform reports CONNECTED")
                    VpnManager.onConnected(remark).also { startMetrics() }
                    return
                }
                VpnProfileState.STATE_FAILED -> {
                    fail(context, context.getString(R.string.ikev2_ike_error), null); return
                }
                VpnProfileState.STATE_DISCONNECTED -> {
                    if (System.currentTimeMillis() > deadline - CONNECT_TIMEOUT_MS + 5_000L) Unit
                }
                else -> Unit
            }
            runCatching { Thread.sleep(POLL_INTERVAL_MS) }.onFailure { return }
        }
        note("no CONNECTED after ${CONNECT_TIMEOUT_MS / 1000}s (last state ${stateName(lastLogged)}); the gateway handshake did not finish")
        fail(context, context.getString(R.string.ikev2_connect_timeout), null)
    }

    private fun stateName(state: Int?): String = when (state) {
        VpnProfileState.STATE_CONNECTED -> "CONNECTED"
        VpnProfileState.STATE_CONNECTING -> "CONNECTING"
        VpnProfileState.STATE_DISCONNECTED -> "DISCONNECTED"
        VpnProfileState.STATE_FAILED -> "FAILED"
        null -> "unknown"
        else -> "state $state"
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun currentState(context: Context): Int? = runCatching {
        context.getSystemService(android.net.VpnManager::class.java)
            ?.getProvisionedVpnProfileState()?.state
    }.getOrNull()

    private fun fail(context: Context, reason: String, cause: Throwable?) {
        note("failed: $reason", cause)
        activeRemark = null
        runCatching {
            context.getSystemService(android.net.VpnManager::class.java)?.stopProvisionedVpnProfile()
        }
        forgetProvisionedProfile(context)
        VpnManager.onError(reason)
    }

    private fun startMetrics() {
        if (metricsJob?.isActive == true) return
        val startedAt = System.currentTimeMillis()
        var lastRx = android.net.TrafficStats.getTotalRxBytes()
        var lastTx = android.net.TrafficStats.getTotalTxBytes()
        var totalDown = 0L
        var totalUp = 0L
        metricsJob = metricsScope.launch {
            while (isActive) {
                delay(1_000)
                if (activeRemark == null) break
                val rx = android.net.TrafficStats.getTotalRxBytes()
                val tx = android.net.TrafficStats.getTotalTxBytes()

                val down = if (rx >= 0 && lastRx >= 0 && rx >= lastRx) rx - lastRx else 0L
                val up = if (tx >= 0 && lastTx >= 0 && tx >= lastTx) tx - lastTx else 0L
                lastRx = rx
                lastTx = tx
                totalDown += down
                totalUp += up
                VpnManager.onMetrics(
                    ((System.currentTimeMillis() - startedAt) / 1000).toInt(),
                    down, up, totalDown, totalUp,
                )
            }
        }
    }

    private fun stopMetrics() {
        metricsJob?.cancel()
        metricsJob = null
    }

    private val metricsScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var metricsJob: Job? = null

    private fun observeEntitlement(context: Context) {
        if (entitlementWatch?.isActive == true) return
        val app = context.applicationContext
        entitlementWatch = AndroidEntitlement.from(app)?.observeLoss(metricsScope) { stop(app) }
    }

    fun stop(context: Context): Unit = synchronized(platformLock) {
        entitlementWatch?.cancel()
        entitlementWatch = null
        stopMetrics()
        activeRemark = null
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            runCatching {
                context.getSystemService(android.net.VpnManager::class.java)?.stopProvisionedVpnProfile()
            }
            forgetProvisionedProfile(context)
        }
        VpnManager.onDisconnectedFor({ it == VpnManager.KIND_IKEV2 })
    }

    fun forgetProvisionedProfile(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        runCatching {
            context.getSystemService(android.net.VpnManager::class.java)?.deleteProvisionedVpnProfile()
        }.onFailure { Log.w(TAG, "deleteProvisionedVpnProfile failed", it) }
    }

    fun onPlatformEvent(context: Context, state: Int?, reason: String?) {
        if (BuildConfig.SUBSCRIPTION_BETA_ENABLED || !AndroidEntitlement.allowed(context)) {
            stop(context)
            return
        }
        val remark = activeRemark ?: return
        when {
            reason != null -> fail(context, reason, null)
            state == VpnProfileState.STATE_CONNECTED -> VpnManager.onConnected(remark).also { startMetrics() }
            state == VpnProfileState.STATE_DISCONNECTED -> {
                activeRemark = null
                VpnManager.onDisconnectedFor({ it == VpnManager.KIND_IKEV2 })
            }
        }
    }

    fun resync(context: Context): Boolean {
        if (BuildConfig.SUBSCRIPTION_BETA_ENABLED || !AndroidEntitlement.allowed(context)) {
            stop(context)
            return false
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return isActive
        val state = currentState(context) ?: return isActive
        val up = state == VpnProfileState.STATE_CONNECTED || state == VpnProfileState.STATE_CONNECTING
        if (up && activeRemark == null) {
            activeRemark = context.getString(R.string.ikev2_adopted_session)
            // An adopted session (app reopened while IKEv2 is up) needs its
            // kind too, or the health probe would treat it as Xray.
            VpnManager.setActiveKind(VpnManager.KIND_IKEV2)
            if (state == VpnProfileState.STATE_CONNECTED) VpnManager.onConnected(activeRemark).also { startMetrics() }
            else VpnManager.onStarting(activeRemark!!)
        } else if (!up && activeRemark != null) {
            activeRemark = null
            VpnManager.onDisconnectedFor({ it == VpnManager.KIND_IKEV2 })
        }
        return up
    }

    private class Materials(
        val auth: Ikev2Auth,
        val serverCa: X509Certificate?,
        val cert: Pair<X509Certificate, PrivateKey>?,
    )

    @RequiresApi(Build.VERSION_CODES.R)
    private fun materials(context: Context, profile: Ikev2Profile): Materials {
        val auth = profile.effectiveAuth
        return Materials(
            auth = auth,
            serverCa = parseCa(profile.caCertPem),

            cert = if (auth == Ikev2Auth.CERTIFICATE || auth == Ikev2Auth.EAP_TLS) {
                loadClientCert(context, profile)
            } else null,
        )
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun buildAdvanced(profile: Ikev2Profile, m: Materials): Ikev2VpnProfile? {
        // The advanced path is the only one that can carry the full proposal
        // set, so every authentication method goes through it. PSK and
        // certificate profiles used to be pushed to the simple builder, which
        // silently dropped every custom proposal.
        val wanted = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            (m.auth == Ikev2Auth.EAP_MSCHAPV2 || m.auth == Ikev2Auth.PSK ||
                m.auth == Ikev2Auth.CERTIFICATE ||
                profile.remoteId.isNotBlank() || profile.ikeProposal.isNotBlank() ||
                profile.espProposal.isNotBlank())
        if (!wanted) return null
        return buildViaIkeParams(profile, m.auth, m.cert, m.serverCa)
            ?: null.also { Log.w(TAG, "advanced IKE parameters were not usable") }
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun buildSimple(profile: Ikev2Profile, m: Materials): Ikev2VpnProfile {
        val auth = m.auth
        val cert = m.cert
        val serverCa = m.serverCa
        val identity = localIdentity(profile, cert?.first)

        Log.i(TAG, "IKEv2 simple params: identity=$identity mtu=${profile.mtu} (platform adds mobike)")
        val builder = Ikev2VpnProfile.Builder(profile.server, identity)
        tune(builder, profile)
        applyAuth(builder, profile, auth, cert, serverCa)
        return builder.build()
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun buildViaIkeParams(
        profile: Ikev2Profile,
        auth: Ikev2Auth,
        cert: Pair<X509Certificate, PrivateKey>?,
        serverCa: X509Certificate?,
    ): Ikev2VpnProfile? = runCatching {
        val server = profile.server.trim()
        val ike = IkeSessionParams.Builder()
        // The platform only exposes a hostname setter, there is no address
        // variant. A numeric literal is handed over as is: the resolver
        // understands it without a DNS round trip.
        ike.setServerHostname(server)
        ike.setLocalIdentification(ikeIdentification(localIdentity(profile, cert?.first)))
        ike.addIkeOption(IkeSessionParams.IKE_OPTION_MOBIKE)
        val remoteId = profile.remoteId.trim()
        // The platform refuses to build session params without a remote
        // identification, so the server address is used when the profile does
        // not carry one.
        val remoteIdent = remoteId.ifEmpty { server }
        if (remoteIdent.isNotBlank()) {
            ike.setRemoteIdentification(ikeIdentification(remoteIdent))
        }
        // The server usually announces a name while the profile only knows an
        // address, so the peer identity has to be accepted as is. Without this
        // the handshake fails on an identity mismatch.
        ike.addIkeOption(IkeSessionParams.IKE_OPTION_ACCEPT_ANY_REMOTE_ID)
        when (auth) {
            Ikev2Auth.PSK -> ike.setAuthPsk(profile.plainPsk().toByteArray())
            Ikev2Auth.CERTIFICATE, Ikev2Auth.EAP_TLS -> {
                val (chainCert, key) = cert ?: return@runCatching null
                if (serverCa == null) {
                    Log.w(TAG, "certificate authentication needs a CA certificate")
                    return@runCatching null
                }
                ike.setAuthDigitalSignature(serverCa, chainCert, key)
            }

            Ikev2Auth.EAP_MSCHAPV2 -> {
                val user = profile.username.trim()
                val pass = profile.plainPassword()
                if (user.isBlank() || pass.isBlank()) return@runCatching null
                val eap = EapSessionConfig.Builder()
                    .setEapMsChapV2Config(user, pass)
                    .build()
                ike.setAuthEap(serverCa, eap)
            }
        }

        val ikeProposals = Ikev2Proposals.parseIke(profile.ikeProposal)
            .ifEmpty { Ikev2Proposals.defaultIkeVariants() }
        ikeProposals.forEach { ike.addIkeSaProposal(it) }

        val child = TunnelModeChildSessionParams.Builder()
        val childProposals = Ikev2Proposals.parseChild(profile.espProposal)
            .ifEmpty { Ikev2Proposals.defaultChildVariants() }
        childProposals.forEach { child.addChildSaProposal(it) }
        child.addInternalAddressRequest(android.system.OsConstants.AF_INET)
            .addInternalAddressRequest(android.system.OsConstants.AF_INET6)
            .addInternalDnsServerRequest(android.system.OsConstants.AF_INET)
            .addInternalDnsServerRequest(android.system.OsConstants.AF_INET6)

        Log.i(TAG, "IKEv2 advanced params: mobike=on remoteId=${profile.effectiveRemoteId} mtu=${profile.mtu}")
        Ikev2VpnProfile.Builder(IkeTunnelConnectionParams(ike.build(), child.build()))
            .also { tune(it, profile) }
            .build()
    }.onFailure { Log.w(TAG, "IkeTunnelConnectionParams build failed", it) }.getOrNull()

    @RequiresApi(Build.VERSION_CODES.R)
    private fun tune(builder: Ikev2VpnProfile.Builder, profile: Ikev2Profile) {
        builder.setMaxMtu(profile.mtu.coerceIn(1280, 1500))

        builder.setMetered(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            builder.setRequiresInternetValidation(true)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            builder.setAutomaticNattKeepaliveTimerEnabled(true)
        }
    }

    @RequiresApi(Build.VERSION_CODES.R)
    private fun applyAuth(
        builder: Ikev2VpnProfile.Builder,
        profile: Ikev2Profile,
        auth: Ikev2Auth,
        cert: Pair<X509Certificate, PrivateKey>?,
        serverCa: X509Certificate?,
    ) {
        when (auth) {
            Ikev2Auth.EAP_MSCHAPV2 ->
                builder.setAuthUsernamePassword(profile.username, profile.plainPassword(), serverCa)
            Ikev2Auth.CERTIFICATE, Ikev2Auth.EAP_TLS -> {
                val (chainCert, key) = cert ?: throw Ikev2Exception(R.string.ikev2_cert_unavailable)
                builder.setAuthDigitalSignature(chainCert, key, serverCa)
            }
            Ikev2Auth.PSK -> builder.setAuthPsk(profile.plainPsk().toByteArray())
        }
    }

    private fun loadClientCert(context: Context, profile: Ikev2Profile): Pair<X509Certificate, PrivateKey> {
        val chain = try {
            KeyChain.getCertificateChain(context, profile.userCertAlias)
        } catch (e: Exception) {
            throw Ikev2Exception(R.string.ikev2_cert_unavailable, e)
        }
        val key = try {
            KeyChain.getPrivateKey(context, profile.userCertAlias)
        } catch (e: Exception) {
            throw Ikev2Exception(R.string.ikev2_cert_unavailable, e)
        }
        if (chain.isNullOrEmpty() || key == null) throw Ikev2Exception(R.string.ikev2_cert_unavailable)

        if (key !is RSAPrivateKey || key.encoded == null) {
            throw Ikev2Exception(R.string.ikev2_cert_not_exportable)
        }
        return (chain.first() as X509Certificate) to key
    }

    internal fun localIdentity(profile: Ikev2Profile, cert: X509Certificate?): String {
        profile.localId.takeIf { it.isNotBlank() }?.let { return it }
        cert?.let { certIdentity(it)?.let { san -> return san } }
        return profile.username.ifBlank { profile.server }
    }

    internal fun certIdentity(cert: X509Certificate): String? {
        val sans = runCatching { cert.subjectAlternativeNames }.getOrNull()
        sans?.forEach { entry ->
            val type = entry.getOrNull(0) as? Int ?: return@forEach
            val value = entry.getOrNull(1) as? String ?: return@forEach
            when (type) {
                2 -> return "@$value"
                1 -> return "@@$value"
                7 -> return value
            }
        }
        val dn = runCatching { cert.subjectX500Principal.name }.getOrNull() ?: return null
        val cn = Regex("CN=([^,]+)").find(dn)?.groupValues?.getOrNull(1)?.trim()
        return cn?.takeIf { it.isNotBlank() }?.let { if (it.contains('@')) "@@$it" else "@$it" }
    }

    @RequiresApi(Build.VERSION_CODES.TIRAMISU)
    private fun ikeIdentification(value: String): android.net.ipsec.ike.IkeIdentification =
        when (val id = identityKind(value)) {
            is IdentityKind.Email -> IkeRfc822AddrIdentification(id.value)
            is IdentityKind.Fqdn -> IkeFqdnIdentification(id.value)
            is IdentityKind.Address -> {
                val addr = id.value.takeIf(InetAddresses::isNumericAddress)?.let(InetAddresses::parseNumericAddress)
                when (addr) {
                    is Inet4Address -> IkeIpv4AddrIdentification(addr)
                    is Inet6Address -> IkeIpv6AddrIdentification(addr)
                    else -> IkeFqdnIdentification(id.value)
                }
            }
        }

    internal sealed class IdentityKind(val value: String) {
        class Email(value: String) : IdentityKind(value)
        class Fqdn(value: String) : IdentityKind(value)
        class Address(value: String) : IdentityKind(value)
    }

    internal fun identityKind(value: String): IdentityKind = when {
        value.startsWith("@@") -> IdentityKind.Email(value.removePrefix("@@"))
        value.startsWith("@") -> IdentityKind.Fqdn(value.removePrefix("@"))
        '@' in value -> IdentityKind.Email(value)
        IP_LITERAL.matches(value) -> IdentityKind.Address(value)
        else -> IdentityKind.Fqdn(value)
    }

    private val IP_LITERAL = Regex("""^(\d{1,3}(\.\d{1,3}){3}|[0-9A-Fa-f]*:[0-9A-Fa-f:.]*)$""")

    private fun parseCa(pem: String): X509Certificate? {
        if (pem.isBlank()) return null
        // A bundle may carry more than one certificate; the first one that
        // parses is used as the trust anchor.
        val blocks = PEM_BLOCK.findAll(pem).map { it.value }.toList()
        val candidates = if (blocks.isEmpty()) listOf(pem) else blocks
        var failure: Throwable? = null
        for (block in candidates) {
            val attempt = runCatching {
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(block.toByteArray())) as X509Certificate
            }
            if (attempt.isSuccess) return attempt.getOrThrow()
            failure = attempt.exceptionOrNull()
        }
        throw Ikev2Exception(R.string.ikev2_ca_invalid, failure)
    }

    private val PEM_BLOCK =
        Regex("-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----")
}

class Ikev2Exception(
    val messageRes: Int,
    cause: Throwable? = null,
) : Exception(cause?.message, cause)
