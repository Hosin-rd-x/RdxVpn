package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.entitlement.AndroidEntitlement
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.core.content.IntentCompat
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.LaunchedEffect
import dev.cluvex.zedsecure.entitlement.EntitlementPaywall
import kotlinx.coroutines.Job
import androidx.compose.runtime.remember
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import dev.cluvex.zedsecure.core.AetherAutoConfig
import dev.cluvex.zedsecure.core.AndroidVpn
import dev.cluvex.zedsecure.core.StartPlanner
import dev.cluvex.zedsecure.core.VaultImportBus
import dev.cluvex.zedsecure.core.VpnManager
import dev.cluvex.zedsecure.core.platform.LocaleManager
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.data.net.GeoLookup
import dev.cluvex.zedsecure.data.net.PingService
import dev.cluvex.zedsecure.data.settings.SettingsRepository
import dev.cluvex.zedsecure.domain.model.ThemeMode
import dev.cluvex.zedsecure.platform.AndroidPlatform
import dev.cluvex.zedsecure.ui.MainScaffold
import dev.cluvex.zedsecure.ui.platform.FilePick
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.ui.theme.ZedSecureTheme
import kotlinx.coroutines.CompletableDeferred

class MainActivity : ComponentActivity() {
    private val configRepository: ConfigRepository
        get() = (application as ZedSecureApp).container.configRepository

    private val settingsRepository: SettingsRepository
        get() = (application as ZedSecureApp).container.settingsRepository

    private var pendingStart: StartPlanner.Plan.Start? = null

    private var pendingFoxyRemark: String? = null

    private var pendingSstp: dev.cluvex.zedsecure.domain.config.SstpProfile? = null

    private var pendingSstpRemark: String? = null

    private companion object {
        /** Picked/shared files larger than this are refused instead of being loaded whole into memory. */
        const val MAX_INCOMING_FILE_BYTES = 16 * 1024 * 1024
    }

    private val planner by lazy { StartPlanner(this) }

    /** Bounded read of a picked/shared file; null when it is unreadable or over the size cap. */
    private fun readIncomingBytes(uri: Uri): ByteArray? = runCatching {
        contentResolver.openInputStream(uri)?.use { stream ->
            val out = java.io.ByteArrayOutputStream()
            val buffer = ByteArray(64 * 1024)
            var total = 0
            while (true) {
                val read = stream.read(buffer)
                if (read < 0) break
                total += read
                if (total > MAX_INCOMING_FILE_BYTES) return@use null
                out.write(buffer, 0, read)
            }
            out.toByteArray()
        }
    }.getOrNull()

    private var planning = false

    private val vpnPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val start = pendingStart
            pendingStart = null
            val foxyRemark = pendingFoxyRemark
            pendingFoxyRemark = null
            val sstp = pendingSstp
            pendingSstp = null
            val sstpRemark = pendingSstpRemark
            pendingSstpRemark = null
            if (result.resultCode == RESULT_OK && start != null) {
                AndroidVpn.start(this, start.configJson, start.remark, start.socksPort, start.kind)
            } else if (result.resultCode == RESULT_OK && foxyRemark != null) {
                launchFoxy(foxyRemark)
            } else if (result.resultCode == RESULT_OK && sstp != null) {
                launchSstp(sstpRemark ?: sstp.server, sstp)
            } else if (result.resultCode != RESULT_OK) {
                toast(getString(R.string.vpn_permission_denied))
            }
        }

    private var pendingIkev2Remark: String? = null
    private val ikev2ConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val remark = pendingIkev2Remark
            pendingIkev2Remark = null
            if (result.resultCode == RESULT_OK && remark != null) {
                lifecycleScope.launch(Dispatchers.IO) {
                    dev.cluvex.zedsecure.core.Ikev2Controller.startProvisioned(this@MainActivity, remark)
                }
            } else {
                dev.cluvex.zedsecure.core.Ikev2Controller.forgetProvisionedProfile(this)
                VpnManager.onDisconnected()
                if (result.resultCode != RESULT_OK) toast(getString(R.string.vpn_permission_denied))
            }
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    private val openZsxLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            if (uri == null) return@registerForActivityResult
            offerLockedConfig(uri)
        }

    private fun importZsx() {
        openZsxLauncher.launch(arrayOf("*/*"))
    }

    private var filePickPending: CompletableDeferred<FilePick?>? = null
    private val filePickLauncher =
        registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            val pending = filePickPending
            filePickPending = null
            if (uri == null) { pending?.complete(null); return@registerForActivityResult }
            val bytes = readIncomingBytes(uri)
            val name = uri.lastPathSegment?.substringAfterLast('/') ?: "file"
            pending?.complete(if (bytes != null) FilePick(name, bytes) else null)
        }

    private var qrScanPending: ((String?) -> Unit)? = null
    private val qrScanLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val pending = qrScanPending
            qrScanPending = null
            pending?.invoke(
                result.data?.getStringExtra(dev.cluvex.zedsecure.qr.QrScanActivity.EXTRA_RESULT)
                    ?.takeIf { result.resultCode == RESULT_OK },
            )
        }

    private var imagePickPending: CompletableDeferred<ByteArray?>? = null
    private val imagePickLauncher =
        registerForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri ->
            val pending = imagePickPending
            imagePickPending = null
            pending?.complete(
                uri?.let { readIncomingBytes(it) },
            )
        }

    private suspend fun pickImage(): ByteArray? {
        imagePickPending?.complete(null)
        val deferred = CompletableDeferred<ByteArray?>()
        imagePickPending = deferred
        imagePickLauncher.launch(
            androidx.activity.result.PickVisualMediaRequest(
                ActivityResultContracts.PickVisualMedia.ImageOnly,
            ),
        )
        return deferred.await()
    }

    private fun scanQr(onResult: (String?) -> Unit) {
        qrScanPending?.invoke(null)
        qrScanPending = onResult
        qrScanLauncher.launch(Intent(this, dev.cluvex.zedsecure.qr.QrScanActivity::class.java))
    }

    private suspend fun pickFile(): FilePick? {
        filePickPending?.complete(null)
        val deferred = CompletableDeferred<FilePick?>()
        filePickPending = deferred
        filePickLauncher.launch(arrayOf("*/*"))
        return deferred.await()
    }

    private var certInstallPending: CompletableDeferred<dev.cluvex.zedsecure.ui.servers.CertInstallResult>? = null
    private val certInstallLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val pending = certInstallPending
            certInstallPending = null
            pending?.complete(
                if (result.resultCode == RESULT_OK) {
                    dev.cluvex.zedsecure.ui.servers.CertInstallResult.Installed
                } else {
                    dev.cluvex.zedsecure.ui.servers.CertInstallResult.Cancelled
                }
            )
        }

    private suspend fun installCredential(
        bytes: ByteArray,
        suggestedName: String,
    ): dev.cluvex.zedsecure.ui.servers.CertInstallResult {
        certInstallPending?.complete(dev.cluvex.zedsecure.ui.servers.CertInstallResult.Cancelled)
        val deferred = CompletableDeferred<dev.cluvex.zedsecure.ui.servers.CertInstallResult>()
        certInstallPending = deferred
        val intent = android.security.KeyChain.createInstallIntent().apply {
            putExtra(android.security.KeyChain.EXTRA_PKCS12, bytes)
            if (suggestedName.isNotBlank()) {
                putExtra(android.security.KeyChain.EXTRA_NAME, suggestedName)
            }
        }
        return runCatching { certInstallLauncher.launch(intent); deferred.await() }
            .getOrElse {
                certInstallPending = null
                dev.cluvex.zedsecure.ui.servers.CertInstallResult.Unsupported
            }
    }

    private val androidPlatform by lazy { AndroidPlatform(this, ::pickFile, ::scanQr, ::pickImage) }

    override fun attachBaseContext(newBase: Context) {
        val tag = SettingsRepository.readLanguageTag(newBase)
        super.attachBaseContext(LocaleManager.wrap(newBase, tag))
    }

    override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
        super.onConfigurationChanged(newConfig)
        LocaleManager.reassert(SettingsRepository.readLanguageTag(this))
    }

    private val entitlement get() = (application as ZedSecureApp).entitlement
    private var lastSubscriptionRefreshAt = 0L
    private var subscriptionRefresh: Job? = null
    private var notificationPermissionChecked = false

    override fun onResume() {
        super.onResume()
        entitlement?.resume()
        if (AndroidEntitlement.allowed(this)) {
            runCatching { dev.cluvex.zedsecure.core.Ikev2Controller.resync(this) }
            refreshSubscriptionsOnOpen()
        }
    }

    /**
     * Entering the app pulls the newest subscription configs (blacklisted
     * servers are skipped) and gives servers that were never tested their
     * first ping, so failures are dropped once instead of on every launch.
     */
    private fun refreshSubscriptionsOnOpen() {
        if (!AndroidEntitlement.allowed(this)) return
        val now = System.currentTimeMillis()
        if (now - lastSubscriptionRefreshAt < 60_000L) return
        lastSubscriptionRefreshAt = now
        val container = (application as ZedSecureApp).container
        subscriptionRefresh = lifecycleScope.launch {
            val repo = container.configRepository
            runCatching { repo.updateAllSubscriptions() }
            if (!AndroidEntitlement.allowed(this@MainActivity)) return@launch
            val settings = container.settingsRepository.settings.value
            if (!settings.autoTestAfterUpdate) return@launch
            val untested = repo.profiles.value.filter { it.lastPingMs == null && !it.isLocked }
            if (untested.isNotEmpty()) {
                PingService.measureAll(
                    untested,
                    useRealDelay = true,
                    concurrency = settings.realPingConcurrency,
                    delayUrl = settings.delayTestUrl,
                    chainConfig = repo::chainProbeConfig,
                    detectCountry = settings.detectServerLocation,
                ) { id, ms, cc ->
                    repo.setPing(id, ms, cc, persist = false)
                }
                repo.flushProfiles()
                if (settings.autoRemoveInvalidAfterTest) repo.sortByTestResults() // 3.8.27 beta: demote, never delete
                if (settings.autoSortAfterTest) repo.sortByTestResults()
            }
            // 3.8.22: servers already pinged on an older build never
            // learned a country, so they would stay flagless until a
            // manual refresh. Learn it now WITHOUT re-pinging — just the
            // geo lookup (our server answers first) — so flags show up
            // on the first open after the update.
            // 3.8.27-beta.3: Foxy relays all showed the US flag; give them back
            // the country Mozilla assigned (no network needed).
            run {
                val migrations = getSharedPreferences("rdx_migrations", Context.MODE_PRIVATE)
                if (!migrations.getBoolean("rdx_flags_v3_foxy", false)) {
                    runCatching { repo.repairFoxyCountries() }
                    migrations.edit().putBoolean("rdx_flags_v3_foxy", true).apply()
                }
            }
            if (settings.detectServerLocation) {
                // 3.8.26: relearn every flag once with the fixed lookup.
                val migrations = getSharedPreferences("rdx_migrations", Context.MODE_PRIVATE)
                if (!migrations.getBoolean("rdx_flags_v2", false)) {
                    runCatching { repo.resetLearnedCountries() }
                    migrations.edit().putBoolean("rdx_flags_v2", true).apply()
                }
                val flagless = repo.profiles.value.filter { it.lastPingMs != null && it.countryCode == null && !it.isLocked }
                if (flagless.isNotEmpty()) {
                    flagless.map { profile ->
                        async {
                            runCatching { GeoLookup.countryFor(profile) }.getOrNull()?.let { code ->
                                repo.setPing(profile.id, profile.lastPingMs, code, persist = false)
                            }
                        }
                    }.awaitAll()
                    repo.flushProfiles()
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (!AndroidEntitlement.allowed(this)) {
            // Require another explicit tap/share once unlocked; never queue a connection.
            setIntent(Intent(this, MainActivity::class.java))
            return
        }
        if (!handleDeepLink(intent)) handleIncomingFile(intent)
        handleConnectRequest(intent)
    }

    private fun handleDeepLink(intent: Intent?): Boolean {
        if (intent?.action != Intent.ACTION_VIEW) return false
        val data = intent.data ?: return false
        val scheme = data.scheme?.lowercase() ?: return false
        if (scheme !in dev.cluvex.zedsecure.domain.config.DeepLinkParser.SCHEMES) return false
        val request = dev.cluvex.zedsecure.domain.config.DeepLinkParser.parse(intent.dataString.orEmpty())
        if (request == null) {
            toast(getString(R.string.config_invalid))
        } else {
            dev.cluvex.zedsecure.core.DeepLinkBus.request(request)
        }
        return true
    }

    private fun handleConnectRequest(intent: Intent?) {
        if (intent?.action != dev.cluvex.zedsecure.core.VpnNotifications.ACTION_CONNECT) return

        intent.action = null
        if (VpnManager.status.value.state.isActive) return
        toggleConnection()
    }

    private fun handleIncomingFile(intent: Intent?) {
        val uri = when (intent?.action) {
            Intent.ACTION_VIEW -> intent.data
            Intent.ACTION_SEND -> IntentCompat.getParcelableExtra(
                intent, Intent.EXTRA_STREAM, Uri::class.java,
            )
            else -> null
        } ?: return

        val bytes = readIncomingBytes(uri)
        if (bytes == null) {
            toast(getString(R.string.file_open_unreadable))
            return
        }

        val peeked = runCatching { configRepository.peekLocked(bytes) }
        if (peeked.getOrNull() != null ||
            peeked.exceptionOrNull() is dev.cluvex.zedsecure.crypto.ZsxLegacyException
        ) {
            offerLockedConfig(bytes)
            return
        }
        importSharedConfigText(bytes)
    }

    private fun offerLockedConfig(uri: Uri) {
        if (!AndroidEntitlement.allowed(this)) return
        val bytes = readIncomingBytes(uri)
        if (bytes == null) {
            toast(getString(R.string.zsx_invalid))
            return
        }
        offerLockedConfig(bytes)
    }

    private fun offerLockedConfig(bytes: ByteArray) {
        val peeked = runCatching { configRepository.peekLocked(bytes) }
        val meta = peeked.getOrNull()
        if (meta == null) {
            val legacy = peeked.exceptionOrNull() is dev.cluvex.zedsecure.crypto.ZsxLegacyException
            toast(getString(if (legacy) R.string.zsx_legacy else R.string.zsx_invalid))
            return
        }
        if (meta.isExpired) {
            toast(getString(R.string.zsx_expired))
            return
        }
        VaultImportBus.request(bytes, meta)
    }

    /** A plain config file (.conf / .ovpn / link list / sing-box json) opens straight into the app. */
    private fun importSharedConfigText(bytes: ByteArray) {
        val head = bytes.decodeToString(0, minOf(bytes.size, 10), throwOnInvalidSequence = false)
        if (head.startsWith("NPVT") || head.startsWith("NPVS")) {
            lifecycleScope.launch { toast(getString(R.string.file_open_npvs)) }
            return
        }
        val text = bytes.decodeToString(throwOnInvalidSequence = false)
            .replace('\u0000', ' ')
            .trim()
        if (text.isEmpty()) {
            toast(getString(R.string.file_open_unreadable))
            return
        }
        lifecycleScope.launch(Dispatchers.Default) {
            if (!AndroidEntitlement.allowed(this@MainActivity)) return@launch
            val message = runCatching {
                configRepository.importPasted(text).fold(
                    onSuccess = { r ->
                        when {
                            r.count > 0 -> getString(R.string.servers_imported, r.count)
                            r.duplicates > 0 -> getString(R.string.servers_already_added, r.duplicates)
                            else -> getString(R.string.config_invalid)
                        }
                    },
                    onFailure = { getString(R.string.config_invalid) },
                )
            }.getOrElse { getString(R.string.config_invalid) }
            withContext(Dispatchers.Main) { toast(message) }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        dev.cluvex.zedsecure.core.Ikev2CertBridgeAndroid.install(this)
        dev.cluvex.zedsecure.core.CertImportAndroid.installer = ::installCredential
        dev.cluvex.zedsecure.core.CertImportAndroid.install()
        dev.cluvex.zedsecure.foxy.FoxyImportAndroid.install(this)
        if (AndroidEntitlement.allowed(this)) {
            maybeRequestNotificationPermission()
            if (savedInstanceState == null) {
                if (!handleDeepLink(intent)) handleIncomingFile(intent)
            }
            handleConnectRequest(intent)
        } else {
            setIntent(Intent(this, MainActivity::class.java))
        }
        val repo = (application as ZedSecureApp).container.settingsRepository
        enableEdgeToEdge()
        setContent {
            val settings by repo.settings.collectAsStateWithLifecycle()
            val dark = when (settings.themeMode) {
                ThemeMode.System -> isSystemInDarkTheme()
                ThemeMode.Light -> false
                ThemeMode.Dark -> true
            }
            val langTag = settings.language.tag ?: resources.configuration.locales[0].language
            ZedSecureTheme(
                darkTheme = dark,
                dynamicColor = settings.dynamicColor,
                accentColor = settings.accentColor,
                amoledBlack = settings.amoledBlack,
                colorStyle = settings.colorStyle,
                colorContrast = settings.colorContrast,
                design = settings.appDesign,
                bento = settings.bento,
                animateColors = !settings.reduceMotion,
                languageTag = langTag,
                fontScale = settings.uiFontScale.scale,
                font = settings.uiFont,
                uiScale = settings.uiScale,
            ) {
                val guard = entitlement
                var renewal by remember { mutableStateOf(false) }
                if (guard != null) {
                    val access by guard.state.collectAsStateWithLifecycle()
                    val allowed = access.lease != null && guard.allows()
                    LaunchedEffect(allowed) {
                        if (allowed) {
                            if (!notificationPermissionChecked) maybeRequestNotificationPermission()
                            refreshSubscriptionsOnOpen()
                        } else {
                            renewal = false
                            subscriptionRefresh?.cancel()
                            pendingStart = null
                            pendingFoxyRemark = null
                            pendingSstp = null
                            pendingSstpRemark = null
                            pendingIkev2Remark = null
                        }
                    }
                    if (!allowed) {
                        EntitlementPaywall(guard, access, langTag)
                        return@ZedSecureTheme
                    }
                    if (renewal) EntitlementPaywall(guard, access, langTag, onDismiss = { renewal = false })
                }
                val subscriptionSettingsItem: (@androidx.compose.runtime.Composable () -> Unit)? =
                    if (guard == null) null else {
                        {
                            androidx.compose.material3.TextButton(onClick = { renewal = true }) {
                                androidx.compose.material3.Text(androidx.compose.ui.res.stringResource(R.string.entitlement_title))
                            }
                        }
                    }
                CompositionLocalProvider(LocalPlatform provides androidPlatform) {
                    MainScaffold(
                        settings = settings,
                        configRepository = configRepository,
                        onToggleConnection = ::toggleConnection,
                        onActiveServerChanged = ::switchActiveServer,
                        onImportZsx = ::importZsx,
                        subscriptionSettingsItem = subscriptionSettingsItem,
                        onUpdateSettings = repo::update,
                        onLanguage = { lang ->
                            repo.update { it.copy(language = lang) }
                            recreate()
                        },
                        appVersion = dev.cluvex.zedsecure.BuildConfig.VERSION_NAME,
                        onAetherAuto = { onProgress ->
                            if (AndroidEntitlement.allowed(this)) AetherAutoConfig.runAuto(applicationContext, onProgress)
                            else Result.failure(IllegalStateException(AndroidEntitlement.error(this)))
                        },
                        onAetherScan = { args, onProgress ->
                            if (AndroidEntitlement.allowed(this)) AetherAutoConfig.scanEndpoint(applicationContext, args, onProgress)
                            else Result.failure(IllegalStateException(AndroidEntitlement.error(this)))
                        },
                        onAetherConnect = {
                            // Only start when idle: when a tunnel is already
                            // running, onServerActivated's restart path owns
                            // the switch, and toggling here would stop it.
                            val st = VpnManager.status.value.state
                            if (!st.isActive && !st.isTransitioning) toggleConnection()
                        },
                    )

                    dev.cluvex.zedsecure.ui.OpenConnectAuthDialog()
                    dev.cluvex.zedsecure.ui.OpenConnectCertTrustDialog(
                        onRemember = { hash ->
                            configRepository.activeProfile()?.let {
                                configRepository.rememberOpenConnectCert(it.id, hash)
                            }
                        },
                    )
                    dev.cluvex.zedsecure.ui.OpenConnectSsoDialog()
                }
            }
        }
    }

    private val switchStopTimeoutMs = 8_000L

    private val switchSettleMs = 350L

    private fun switchActiveServer() {
        if (!VpnManager.status.value.state.isActive) return
        lifecycleScope.launch {
            toggleConnection()
            val stopped = withTimeoutOrNull(switchStopTimeoutMs) {
                VpnManager.status.first { !it.state.isActive && !it.state.isTransitioning }
                true
            } != null
            if (!stopped) {
                toast(getString(R.string.switch_server_timeout))
                return@launch
            }

            delay(switchSettleMs)
            toggleConnection()
        }
    }

    private fun toggleConnection() {
        val state = VpnManager.status.value.state
        if (state.isActive || state.isTransitioning) {
            if (dev.cluvex.zedsecure.core.Ikev2Controller.isActive) {
                dev.cluvex.zedsecure.core.Ikev2Controller.stop(this)
                return
            }
            if (dev.cluvex.zedsecure.foxy.vpn.FoxyVpnService.isActive()) {
                VpnManager.onStopping()
                dev.cluvex.zedsecure.foxy.vpn.FoxyVpnService.stop(this)
                return
            }
            AndroidVpn.stop(this)
            return
        }
        if (!AndroidEntitlement.allowed(this) || planning) return
        val profile = configRepository.activeProfile()
        if (profile == null) {
            toast(getString(R.string.select_config_first))
            return
        }
        planning = true
        lifecycleScope.launch {
            val plan = try {
                withContext(Dispatchers.IO) { planner.plan(profile) }
            } finally {
                planning = false
            }
            if (!AndroidEntitlement.allowed(this@MainActivity)) return@launch
            when (plan) {
                is StartPlanner.Plan.Ikev2 -> startIkev2(plan.remark, plan.profile)
                is StartPlanner.Plan.Foxy -> startFoxy(plan.remark)
                is StartPlanner.Plan.Sstp -> startSstp(plan.remark, plan.profile)
                is StartPlanner.Plan.Failure -> toast(plan.message)
                is StartPlanner.Plan.Start -> {
                    if (plan.proxyOnly) {
                        AndroidVpn.start(this@MainActivity, plan.configJson, plan.remark, plan.socksPort, plan.kind, proxyOnly = true)
                        return@launch
                    }
                    val consent = VpnService.prepare(this@MainActivity)
                    if (consent != null) {
                        pendingStart = plan
                        vpnPermissionLauncher.launch(consent)
                    } else {
                        AndroidVpn.start(this@MainActivity, plan.configJson, plan.remark, plan.socksPort, plan.kind)
                    }
                }
            }
        }
    }

    private fun startFoxy(remark: String) {
        val consent = VpnService.prepare(this)
        if (consent != null) {
            pendingFoxyRemark = remark
            vpnPermissionLauncher.launch(consent)
        } else {
            launchFoxy(remark)
        }
    }

    private fun startSstp(
        remark: String,
        profile: dev.cluvex.zedsecure.domain.config.SstpProfile,
    ) {
        val consent = VpnService.prepare(this)
        if (consent != null) {
            pendingSstp = profile
            pendingSstpRemark = remark
            vpnPermissionLauncher.launch(consent)
        } else {
            launchSstp(remark, profile)
        }
    }

    private fun launchSstp(
        remark: String,
        profile: dev.cluvex.zedsecure.domain.config.SstpProfile,
    ) {
        if (!AndroidEntitlement.allowed(this)) return
        VpnManager.onStarting(remark)
        dev.cluvex.zedsecure.core.SstpBridge.start(this, profile)
        dev.cluvex.zedsecure.core.SstpBridge.watch(lifecycleScope, this, remark)
    }

    private fun launchFoxy(remark: String) {
        if (!AndroidEntitlement.allowed(this)) return
        VpnManager.onStarting(remark)
        dev.cluvex.zedsecure.foxy.vpn.FoxyVpnService.start(this, remark)
    }

    private fun startIkev2(remark: String, ikev2: dev.cluvex.zedsecure.domain.config.Ikev2Profile) {
        if (!AndroidEntitlement.allowed(this)) return
        if (BuildConfig.SUBSCRIPTION_BETA_ENABLED) {
            toast(getString(R.string.ikev2_subscription_beta_unavailable))
            return
        }
        val controller = dev.cluvex.zedsecure.core.Ikev2Controller
        if (!controller.isSupportedSdk) {
            toast(getString(R.string.ikev2_requires_android11))
            return
        }
        if (!controller.isSupported(this)) {
            toast(getString(R.string.ikev2_requires_ipsec))
            return
        }

        if (VpnManager.status.value.state.isActive) {
            if (dev.cluvex.zedsecure.foxy.vpn.FoxyVpnService.isActive()) {
                dev.cluvex.zedsecure.foxy.vpn.FoxyVpnService.stop(this)
            } else {
                AndroidVpn.stop(this)
            }
        }
        VpnManager.onStarting(remark)

        controller.note("connect requested for $remark (server=${ikev2.server}, auth=${ikev2.effectiveAuth})")
        lifecycleScope.launch(Dispatchers.IO) {
            val consent = try {
                controller.provision(this@MainActivity, ikev2)
            } catch (e: dev.cluvex.zedsecure.core.Ikev2Exception) {
                controller.note("provision refused", e.cause ?: e)
                withContext(Dispatchers.Main) { VpnManager.onError(getString(e.messageRes)) }
                return@launch
            } catch (e: Exception) {
                controller.note("provision threw", e)
                withContext(Dispatchers.Main) {
                    VpnManager.onError(e.message ?: getString(R.string.ikev2_failed_generic))
                }
                return@launch
            }
            if (consent != null) {
                withContext(Dispatchers.Main) {
                    if (!AndroidEntitlement.allowed(this@MainActivity)) return@withContext
                    pendingIkev2Remark = remark
                    ikev2ConsentLauncher.launch(consent)
                }
            } else {
                controller.startProvisioned(this@MainActivity, remark)
            }
        }
    }

    private fun maybeRequestNotificationPermission() {
        notificationPermissionChecked = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS)
                != android.content.pm.PackageManager.PERMISSION_GRANTED
            ) {
                notificationPermissionLauncher.launch(android.Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun toast(message: String) {
        Toast.makeText(this, message, Toast.LENGTH_SHORT).show()
    }
}
