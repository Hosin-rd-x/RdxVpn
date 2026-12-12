@file:OptIn(
    androidx.compose.material3.ExperimentalMaterial3Api::class,
    androidx.compose.material3.ExperimentalMaterial3ExpressiveApi::class,
    androidx.compose.foundation.ExperimentalFoundationApi::class,
)

package dev.cluvex.zedsecure.ui.servers

import androidx.compose.foundation.layout.heightIn
import androidx.compose.ui.unit.sp
import org.jetbrains.compose.resources.DrawableResource
import org.jetbrains.compose.resources.StringResource
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.grid.rememberLazyGridState
import sh.calvin.reorderable.ReorderableItem
import sh.calvin.reorderable.rememberReorderableLazyGridState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInRoot
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Button
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.toShape
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.foundation.lazy.grid.itemsIndexed as gridItemsIndexed
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.layout.widthIn
import androidx.compose.material3.AssistChip
import androidx.compose.material3.SheetValue
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.ui.Modifier
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import org.jetbrains.compose.resources.getString
import org.jetbrains.compose.resources.painterResource
import org.jetbrains.compose.resources.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.cluvex.zedsecure.shared.resources.Res
import dev.cluvex.zedsecure.shared.resources.*
import dev.cluvex.zedsecure.data.config.ConfigRepository
import dev.cluvex.zedsecure.data.net.GeoLookup
import dev.cluvex.zedsecure.data.net.PingCoordinator
import dev.cluvex.zedsecure.data.net.PingService
import dev.cluvex.zedsecure.core.AutoSelect
import dev.cluvex.zedsecure.core.FoxyImportBridge
import dev.cluvex.zedsecure.domain.config.AutoSelectIds
import dev.cluvex.zedsecure.domain.config.AetherProfile
import dev.cluvex.zedsecure.domain.config.AetherScanResult
import dev.cluvex.zedsecure.domain.config.ConfigParseException
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.ui.onboarding.TourPins
import dev.cluvex.zedsecure.ui.onboarding.TourTargets
import dev.cluvex.zedsecure.ui.onboarding.tourTarget
import dev.cluvex.zedsecure.ui.onboarding.tourTargetInPage
import dev.cluvex.zedsecure.ui.platform.LocalPlatform
import dev.cluvex.zedsecure.ui.format.formatBytes
import dev.cluvex.zedsecure.ui.components.FlagBadge
import dev.cluvex.zedsecure.ui.components.MorphingBlob
import dev.cluvex.zedsecure.ui.components.PageHeader
import dev.cluvex.zedsecure.ui.theme.Personalization
import dev.cluvex.zedsecure.ui.theme.readableOn
import dev.cluvex.zedsecure.ui.theme.ZedGradients
import dev.cluvex.zedsecure.ui.theme.pingColor
import dev.cluvex.zedsecure.ui.theme.ZedLime
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import dev.cluvex.zedsecure.ui.platform.mouseDragScroll
import dev.cluvex.zedsecure.ui.platform.onSecondaryClick
import dev.cluvex.zedsecure.ui.platform.GridScrollbar
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.ui.draw.clip
import androidx.compose.material3.CircularProgressIndicator

@Composable
fun ServersScreen(
    repository: ConfigRepository,
    contentPadding: PaddingValues,
    onServerActivated: () -> Unit,
    modifier: Modifier = Modifier,
    twoColumns: Boolean = false,
    showAllGroup: Boolean = true,
    confirmRemove: Boolean = true,

    realPingConcurrency: Int = 16,
    delayTestUrl: String = "",
    autoTestAfterUpdate: Boolean = false,
    autoRemoveInvalidAfterTest: Boolean = false,
    autoSortAfterTest: Boolean = false,

    personalization: Personalization = Personalization.Default,
    reduceMotion: Boolean = false,
    // No Aether visibility param: the add-sheet entry shows on every
    // Android host and is hidden only on desktop (LocalPlatform
    // .isComputer, at the call site below). Below API 29 the sheet
    // shows its unavailable note (Platform.supportsAether); the engine
    // refuses Aether below API 29 as well.
    // App-layer auto-config runner (AetherAutoConfig). Null when unwired
    // (e.g. desktop): the sheet then shows its unavailable note.
    onAetherAuto: (suspend (onProgress: (String) -> Unit) -> Result<AetherProfile>)? = null,
    // App-layer endpoint scanner for the manual Aether editor
    // (AetherAutoConfig.scanEndpoint). Null hides the scan button.
    onAetherScan: (suspend (args: List<String>, onProgress: (String) -> Unit) -> Result<AetherScanResult>)? = null,
    // App-layer one-tap start: with no tunnel running, onServerActivated
    // alone would only arm Aether for the Home connect button, so the app
    // layer supplies a start-when-idle hook that makes the sheet's single
    // button a real one-tap connect. Null on unwired platforms.
    onAetherConnect: (() -> Unit)? = null,
    detectServerLocation: Boolean = false,
    addRequest: Boolean = false,
    onAddRequestConsumed: () -> Unit = {},
) {
    val platform = LocalPlatform.current
    val scope = rememberCoroutineScope()
    val entranceStart = remember { System.currentTimeMillis() }
    val design = dev.cluvex.zedsecure.ui.theme.LocalAppDesign.current
    val bento = design == dev.cluvex.zedsecure.domain.model.AppDesign.Bento
    val springIn = !reduceMotion && (design == dev.cluvex.zedsecure.domain.model.AppDesign.Pixel || bento)
    var query by rememberSaveable { mutableStateOf("") }
    val lockedCannotShare = stringResource(Res.string.locked_cannot_share)
    val subAutoNamePattern = stringResource(Res.string.sub_auto_name)

    /** "Subscription link 1", "Subscription link 2", … — never collides with a name in use. */
    fun nextAutoSubName(): String {
        val taken = repository.subscriptions.value.map { it.name }.toSet()
        var i = 1
        while (true) {
            val candidate = subAutoNamePattern.replace("%1\$d", i.toString()).replace("%d", i.toString())
            if (candidate !in taken) return candidate
            i++
        }
    }

    fun toastImportFailure(e: Throwable) {
        if (e is ConfigRepository.SubscriptionNotFetchedException) {
            scope.launch {
                platform.toast(
                    if (e.savedForLater) getString(Res.string.subs_saved_unreachable, e.name)
                    else getString(Res.string.subs_failed),
                )
            }
            return
        }
        val ovpn = (e as? dev.cluvex.zedsecure.domain.config.OvpnConfig.UnsupportedException)?.reason
        val res = when {
            ovpn != null -> when (ovpn) {
                dev.cluvex.zedsecure.domain.config.OvpnConfig.Reason.NoRemote -> Res.string.import_err_ovpn_no_remote
                dev.cluvex.zedsecure.domain.config.OvpnConfig.Reason.Tap -> Res.string.import_err_ovpn_tap
                dev.cluvex.zedsecure.domain.config.OvpnConfig.Reason.ExternalFiles -> Res.string.import_err_ovpn_files
                dev.cluvex.zedsecure.domain.config.OvpnConfig.Reason.UnsupportedCredentials ->
                    Res.string.import_err_ovpn_creds
            }

            e is dev.cluvex.zedsecure.domain.config.AmneziaLink.UnsupportedException -> when (e.reason) {
                dev.cluvex.zedsecure.domain.config.AmneziaLink.Reason.Backup ->
                    Res.string.import_err_amnezia_backup
                dev.cluvex.zedsecure.domain.config.AmneziaLink.Reason.Subscription ->
                    Res.string.import_err_amnezia_subscription
                dev.cluvex.zedsecure.domain.config.AmneziaLink.Reason.NoRunnableContainer ->
                    Res.string.import_err_amnezia_unsupported
            }
            else -> when ((e as? ConfigParseException)?.reason) {
                ConfigParseException.Reason.UnsupportedSsCipher -> Res.string.import_err_ss_cipher
                ConfigParseException.Reason.MissingSsCipher -> Res.string.import_err_ss_no_cipher
                ConfigParseException.Reason.UnsupportedSsPlugin -> Res.string.import_err_ss_plugin
                else -> Res.string.config_invalid
            }
        }
        scope.launch { platform.toast(getString(res)) }
    }

    fun toastRes(res: StringResource, vararg args: Any) {
        scope.launch { platform.toast(getString(res, *args)) }
    }

    val customJsonInvalid = stringResource(Res.string.custom_json_invalid)
    val singBoxJsonInvalid = stringResource(Res.string.singbox_json_invalid)

    var obfuscateCandidates by remember { mutableStateOf<List<String>>(emptyList()) }

    var ovpnPrompt by remember { mutableStateOf<OvpnPrompt?>(null) }

    suspend fun offerObfuscationAfter(block: suspend () -> Unit) {
        val before = repository.profiles.value.map { it.id }.toSet()
        block()
        val fresh = repository.profiles.value.map { it.id }.filterNot { it in before }
        if (fresh.isNotEmpty()) obfuscateCandidates = repository.plainWireguardAmong(fresh)
    }

    fun importScanned(text: String, subscriptionId: String) {
        scope.launch(kotlinx.coroutines.Dispatchers.Default) {
            var outcome: Result<dev.cluvex.zedsecure.data.config.ConfigRepository.PastedImport>? = null
            val autoName = nextAutoSubName()
            offerObfuscationAfter { outcome = repository.importPasted(text, subscriptionId, autoName) }
            outcome!!
                .onSuccess { r ->
                    platform.toast(
                        when {
                            r.subscription -> getString(Res.string.subs_imported, r.subscriptionName, r.count)
                            r.count > 0 -> getString(Res.string.servers_imported, r.count)

                            r.duplicates > 0 -> getString(Res.string.servers_already_added, r.duplicates)
                            else -> getString(Res.string.config_invalid)
                        },
                    )
                }
                .onFailure { toastImportFailure(it) }
        }
    }

    fun importFromFile(subscriptionId: String) {
        scope.launch {
            val picked = platform.pickFileBytes() ?: return@launch
            val text = picked.bytes.decodeToString()
            if (text.isBlank()) {
                toastRes(Res.string.config_invalid)
                return@launch
            }
            val fileName = picked.name.substringBeforeLast('.').takeIf { it.isNotBlank() }

            val namedOvpn = picked.name.endsWith(".ovpn", ignoreCase = true)
            val info = runCatching {
                dev.cluvex.zedsecure.domain.config.OvpnConfig
                    .takeIf { namedOvpn || it.looksLikeOvpn(text) }?.inspect(text)
            }
            info.onFailure {
                toastImportFailure(it)

                if (namedOvpn) return@launch
            }
            val ovpn = info.getOrNull()
            if (ovpn != null && ovpn.needsCredentials && !ovpn.hasInlineCredentials) {
                ovpnPrompt = OvpnPrompt(text = text, name = fileName ?: ovpn.name)
                return@launch
            }
            if (ovpn != null) {
                repository.addOvpn(text, name = fileName ?: ovpn.name, subscriptionId = subscriptionId)
                    .onSuccess { platform.toast(getString(Res.string.servers_imported, 1)) }
                    .onFailure { toastImportFailure(it) }
                return@launch
            }
            val autoName = nextAutoSubName()
            withContext(kotlinx.coroutines.Dispatchers.Default) {
                repository.importPasted(text, subscriptionId, autoName)
            }
                .onSuccess { r ->
                    platform.toast(
                        when {
                            r.subscription -> getString(Res.string.subs_imported, r.subscriptionName, r.count)
                            r.count > 0 -> getString(Res.string.servers_imported, r.count)
                            r.duplicates > 0 -> getString(Res.string.servers_already_added, r.duplicates)
                            else -> getString(Res.string.config_invalid)
                        },
                    )
                }
                .onFailure { toastImportFailure(it) }
        }
    }

    fun importFromClipboard(subscriptionId: String) {
        val text = platform.readClipboard()
        if (text.isNullOrBlank()) {
            toastRes(Res.string.paste_empty)
            return
        }

        scope.launch(kotlinx.coroutines.Dispatchers.Default) {
            var outcome: Result<dev.cluvex.zedsecure.data.config.ConfigRepository.PastedImport>? = null
            val autoName = nextAutoSubName()
            offerObfuscationAfter { outcome = repository.importPasted(text, subscriptionId, autoName) }
            outcome!!
                .onSuccess { r ->
                    platform.toast(
                        when {
                            r.subscription -> getString(Res.string.subs_imported, r.subscriptionName, r.count)
                            r.count > 0 -> getString(Res.string.servers_imported, r.count)

                            r.duplicates > 0 -> getString(Res.string.servers_already_added, r.duplicates)
                            else -> getString(Res.string.config_invalid)
                        },
                    )
                }
                .onFailure { toastImportFailure(it) }
        }
    }
    val profiles by repository.profiles.collectAsStateWithLifecycle()
    // 3.8.27 beta: location view (default on) and which countries are open.
    var locationView by remember { mutableStateOf(repository.locationView) }
    var expandedGroups by remember { mutableStateOf(setOf<String>()) }
    var collapsedGroups by remember { mutableStateOf(setOf<String>()) }
    val subscriptions by repository.subscriptions.collectAsStateWithLifecycle()
    val activeId by repository.activeId.collectAsStateWithLifecycle()
    val markers by repository.markers.collectAsStateWithLifecycle()

    var foxyImporting by remember { mutableStateOf(false) }
    LaunchedEffect(addRequest) {
        if (addRequest) {
            onAddRequestConsumed()
        }
    }

    fun importFirefoxTunnels() {
        val fetch = FoxyImportBridge.fetch
        if (fetch == null) {
            toastRes(Res.string.foxy_unavailable)
            return
        }
        // A tap used to vanish silently here: the import ran for a long
        // time with no feedback, and a second tap while it ran was
        // swallowed without a word. Say so immediately, both times.
        if (foxyImporting) {
            toastRes(Res.string.foxy_import_busy)
            return
        }
        foxyImporting = true
        toastRes(Res.string.foxy_import_started)
        scope.launch {
            runCatching { fetch() }
                .onFailure { e ->
                    foxyImporting = false
                    // A typed failure carries Mozilla's real answer (e.g.
                    // HTTP 406 = the Fastly wall on this network); anything
                    // else keeps the generic message.
                    val typed = e as? dev.cluvex.zedsecure.core.FoxyImportFailure
                    if (typed?.statusCode != null) {
                        toastRes(Res.string.foxy_import_failed_code, typed.statusCode)
                    } else {
                        toastRes(Res.string.foxy_import_failed)
                    }
                }
                .onSuccess { relays ->
                    foxyImporting = false
                    // An empty list is not "already up to date": Mozilla
                    // answered but sent no usable relays.
                    if (relays.isEmpty()) {
                        toastRes(Res.string.foxy_import_empty)
                        return@onSuccess
                    }
                    val added = repository.addFoxy(relays)
                    if (added > 0) toastRes(Res.string.servers_imported, added)
                    else toastRes(Res.string.foxy_import_none)
                }
        }
    }

    var presetImporting by remember { mutableStateOf(false) }

    /** One-tap: register the built-in subscription links, then fetch them. */
    fun importPresetConfigs() {
        if (presetImporting) return
        presetImporting = true
        scope.launch {
            repository.importPresetSubscriptions(
                listOf(getString(Res.string.preset_sub_name_1)),
            )
                .onFailure {
                    presetImporting = false
                    toastRes(Res.string.subs_failed)
                }
                .onSuccess { added ->
                    presetImporting = false
                    if (added > 0) toastRes(Res.string.servers_imported, added)
                    else toastRes(Res.string.preset_updated)
                }
        }
    }

    var serverPresetImporting by remember { mutableStateOf(false) }

    /** One-tap: register Hossein's own-server subscription link, then fetch it. */
    fun importServerConfigs() {
        if (serverPresetImporting) return
        serverPresetImporting = true
        scope.launch {
            repository.importServerSubscriptions(
                listOf(getString(Res.string.server_sub_name)),
            )
                .onFailure {
                    serverPresetImporting = false
                    toastRes(Res.string.subs_failed)
                }
                .onSuccess { added ->
                    serverPresetImporting = false
                    if (added > 0) toastRes(Res.string.servers_imported, added)
                    else toastRes(Res.string.preset_updated)
                }
        }
    }

    var showAddSheet by rememberSaveable { mutableStateOf(false) }

    // A tour step that lives inside the add sheet: open it for the step, close it after.
    val tourWantsAddSheet = dev.cluvex.zedsecure.ui.onboarding.TourPins.openAddSheet
    LaunchedEffect(tourWantsAddSheet) {
        if (tourWantsAddSheet) {
            kotlinx.coroutines.delay(700)
            showAddSheet = true
        } else {
            showAddSheet = false
        }
    }
    // The tour overlay lives in the app window: a sheet opened while the tour is
    // on some other step would cover it, so keep the sheet shut then. (For the
    // two steps that live inside the sheet, the sheet hosts the overlay itself.)
    val tourPins = dev.cluvex.zedsecure.ui.onboarding.TourPins
    androidx.compose.runtime.LaunchedEffect(
        tourWantsAddSheet,
        showAddSheet,
        tourPins.active,
        tourPins.sheetStepActive,
    ) {
        if (showAddSheet && tourPins.active && !tourPins.sheetStepActive) showAddSheet = false
    }
    var showManual by rememberSaveable { mutableStateOf(false) }

    var fanOpen by rememberSaveable { mutableStateOf(false) }
    var showSubs by rememberSaveable { mutableStateOf(false) }
    var editSubscription by remember { mutableStateOf<dev.cluvex.zedsecure.domain.config.Subscription?>(null) }
    var renameTarget by remember { mutableStateOf<VpnProfile?>(null) }
    var deleteTarget by remember { mutableStateOf<VpnProfile?>(null) }
    var updating by remember { mutableStateOf(false) }

    val pingProgress by PingCoordinator.progress.collectAsStateWithLifecycle()
    val testing = pingProgress != null

    var showRealDelayNote by rememberSaveable { mutableStateOf(false) }
    var overflowOpen by remember { mutableStateOf(false) }
    var pingMenu by remember { mutableStateOf(false) }
    var confirmDeleteAll by remember { mutableStateOf(false) }

    var confirmDeleteInvalid by remember { mutableStateOf<Int?>(null) }
    var editTarget by remember { mutableStateOf<VpnProfile?>(null) }
    var editAsJson by remember(editTarget?.id) { mutableStateOf(false) }

    var moveTarget by remember { mutableStateOf<VpnProfile?>(null) }

    var qrTarget by remember { mutableStateOf<Pair<String, String>?>(null) }
    var showCustomJson by rememberSaveable { mutableStateOf(false) }
    var showPsiphon by rememberSaveable { mutableStateOf(false) }
    var showDnsTunnel by rememberSaveable { mutableStateOf(false) }
    var showMasterDns by rememberSaveable { mutableStateOf(false) }
    var showOpenConnect by rememberSaveable { mutableStateOf(false) }
    var showIkev2 by rememberSaveable { mutableStateOf(false) }
    var showSstp by rememberSaveable { mutableStateOf(false) }
    var showSsh by rememberSaveable { mutableStateOf(false) }
    var showSniSpoof by rememberSaveable { mutableStateOf(false) }
    // Rdx: chains can no longer be created from the add sheet (the entries
    // were removed), but existing chain profiles keep working: their edit
    // sheets below and the chain engine stay in place.
    var showAether by rememberSaveable { mutableStateOf(false) }
    var showAetherManual by rememberSaveable { mutableStateOf(false) }
    var showWarp by rememberSaveable { mutableStateOf(false) }

    val servers = profiles.filterNot { it.isLocked }

    val chainCandidates = servers.filter {
        it.rawPayload() != null && (!it.isCustom || it.isServerless) && !it.isManagedTunnel && !it.isProxyChain &&
            !it.isSingBoxConfig
    }

    val spoofCandidates = servers.filter {
        it.rawPayload() != null && !it.isManagedTunnel && !it.isProxyChain &&
            !it.isCrossChain && !it.isSniSpoof
    }
    val crossCarriers = servers.filter { it.canCarryChain && !it.isCrossChain }
    val crossExits = servers.filter { it.canDialThroughProxy && !it.isCrossChain }

    val udpMismatchTemplate = stringResource(Res.string.crosschain_udp_unsupported)
    val crossPairError: (VpnProfile, VpnProfile) -> String? = { inner, outer ->
        repository.udpMismatch(inner, outer)?.let {
            udpMismatchTemplate.replace("%1\$s", it.protocol).replace("%2\$s", it.carrier)
        }
    }

    val activeGroupIndex: () -> Int = {
        val active = when {
            activeId != null && AutoSelectIds.isAuto(activeId) ->
                runCatching { AutoSelectIds.subscriptionOf(activeId!!) }.getOrNull().orEmpty()
            else -> profiles.firstOrNull { it.id == activeId }?.subscriptionId.orEmpty()
        }
        when {
            active.isEmpty() -> if (showAllGroup) 0 else 1
            else -> subscriptions.indexOfFirst { it.id == active }.takeIf { it >= 0 }?.plus(2)
                ?: if (showAllGroup) 0 else 1
        }
    }

    var groupIndex by rememberSaveable { mutableIntStateOf(activeGroupIndex()) }
    var updatingSubId by remember { mutableStateOf<String?>(null) }
    val openSubscription = subscriptions.getOrNull(groupIndex - 2)
    var openSubscriptionId by remember { mutableStateOf(openSubscription?.id) }
    LaunchedEffect(groupIndex) { openSubscriptionId = subscriptions.getOrNull(groupIndex - 2)?.id }
    LaunchedEffect(subscriptions) {
        val id = openSubscriptionId ?: return@LaunchedEffect
        val index = subscriptions.indexOfFirst { it.id == id }
        if (index >= 0 && index + 2 != groupIndex) groupIndex = index + 2
    }

    fun updateSubscription(sub: dev.cluvex.zedsecure.domain.config.Subscription) {
        if (updatingSubId != null) return
        updatingSubId = sub.id
        scope.launch {
            repository.updateSubscription(sub.id)
                .onSuccess {
                    platform.toast(getString(Res.string.servers_imported, it))
                    // 3.8.22: a manual refresh used to only re-import — the
                    // configs came back with no country and nothing ever
                    // tested them, so no flag was ever learned. Test the
                    // refreshed group right away (same as update-all), with
                    // country detection, so flags appear and survive restart.
                    if (autoTestAfterUpdate) {
                        val group = repository.profiles.value.filter { p -> p.subscriptionId == sub.id }
                        if (group.isNotEmpty()) {
                            repository.clearPings(group.map { p -> p.id }, persist = false)
                            PingService.measureAll(
                                group,
                                useRealDelay = true,
                                concurrency = realPingConcurrency,
                                delayUrl = delayTestUrl,
                                chainConfig = repository::chainProbeConfig,
                                detectCountry = detectServerLocation,
                            ) { id, ms, cc ->
                                repository.setPing(id, ms, cc, persist = false)
                            }
                            repository.flushProfiles()
                            if (autoRemoveInvalidAfterTest) repository.sortByTestResults() // 3.8.27 beta: demote, never delete
                            if (autoSortAfterTest) repository.sortByTestResults()
                        }
                    }
                }
                .onFailure { platform.toast(getString(Res.string.subs_failed)) }
            updatingSubId = null
        }
    }

    androidx.compose.runtime.LaunchedEffect(activeId, subscriptions.size, showAllGroup) {
        groupIndex = activeGroupIndex()
    }

    val shown = when {
        subscriptions.isEmpty() || groupIndex == 0 -> servers
        groupIndex == 1 -> servers.filter { it.subscriptionId.isEmpty() }
        else -> subscriptions.getOrNull(groupIndex - 2)?.let { sub ->
            servers.filter { it.subscriptionId == sub.id }
        } ?: servers
    }

    val headerCount = shown.size

    val autoScope: String? = when {
        subscriptions.isEmpty() || groupIndex == 0 -> null
        groupIndex == 1 -> ""
        else -> subscriptions.getOrNull(groupIndex - 2)?.id
    }
    // Rdx: configs imported while a group tab is open land in that group; "All"/"Manual"
    // keep the historical target (Manual).
    val openGroupId: String = subscriptions.getOrNull(groupIndex - 2)?.id.orEmpty()
    val autoId = AutoSelectIds.of(autoScope)
    val autoMembers = remember(profiles, autoScope) { repository.autoSelectPool(autoScope) }
    val autoSession by AutoSelect.session.collectAsStateWithLifecycle()
    val autoLive = autoSession?.takeIf { it.profileId == autoId }
    val autoLabel = when (autoScope) {
        null -> stringResource(Res.string.auto_group_all)
        "" -> stringResource(Res.string.group_manual)
        else -> subscriptions.firstOrNull { it.id == autoScope }?.name.orEmpty()
    }

    var sstpImporting by remember { mutableStateOf(false) }

    /**
     * One-tap for the Rdx group: pulls the live SSTP list into its own
     * subscription, so new relays show up without an app update. The manual
     * sheet behind the VPN group stays as it was.
     */
    fun importSstpServers() {
        if (sstpImporting) return
        repository.migrateSstpSubscriptionUrl()
        sstpImporting = true
        scope.launch {
            repository.importSubscriptionUrl(
                ConfigRepository.BUNDLED_SSTP_URL,
                ConfigRepository.SSTP_GROUP,
            )
                .onFailure {
                    sstpImporting = false
                    toastRes(Res.string.subs_failed)
                }
                .onSuccess { result ->
                    sstpImporting = false
                    if (result.count > 0) toastRes(Res.string.servers_imported, result.count)
                    else toastRes(Res.string.sstp_online_empty)
                    val subId = repository.subscriptions.value.firstOrNull {
                        it.url.equals(ConfigRepository.BUNDLED_SSTP_URL, ignoreCase = true)
                    }?.id
                    val idx = repository.subscriptions.value.indexOfFirst { it.id == subId }
                    if (idx >= 0) groupIndex = idx + 2
                }
        }
    }

    var selecting by remember { mutableStateOf(false) }
    var selected by remember { mutableStateOf(setOf<String>()) }

    var moveSelectionTo by remember { mutableStateOf(false) }
    var confirmDeleteSelection by remember { mutableStateOf(false) }
    val shownIds = shown.map { it.id }

    androidx.compose.runtime.LaunchedEffect(shownIds) {
        if (selecting) selected = selected.intersect(shownIds.toSet())
    }
    var showAutoSheet by rememberSaveable { mutableStateOf(false) }
    if (showAutoSheet) {
        AutoSelectSheet(
            groupLabel = autoLabel,
            members = autoMembers,
            live = autoLive,
            onDismiss = { showAutoSheet = false },
        )
    }

    if (showRealDelayNote) {
        AlertDialog(
            onDismissRequest = { showRealDelayNote = false },
            confirmButton = {
                TextButton(onClick = { showRealDelayNote = false }) {
                    Text(stringResource(Res.string.action_ok))
                }
            },
            icon = { Icon(painterResource(Res.drawable.ic_speed), contentDescription = null) },
            title = { Text(stringResource(Res.string.real_delay_note_title)) },
            text = {
                Text(
                    stringResource(Res.string.real_delay_note_body),

                    textAlign = androidx.compose.ui.text.style.TextAlign.Start,
                    lineHeight = androidx.compose.material3.MaterialTheme.typography.bodyMedium
                        .fontSize * 1.55f,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
        )
    }

    val pingMenuItems: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit = {
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.ping_tcp_all)) },
            onClick = {
                pingMenu = false

                PingCoordinator.start(
                    profiles = shown,
                    useRealDelay = false,
                    concurrency = realPingConcurrency,
                    delayUrl = delayTestUrl,
                    chainConfig = repository::chainProbeConfig,

                    clearPings = { repository.clearPings(it, persist = false) },
                    detectCountry = detectServerLocation,
                    onResult = { id, ms, cc -> repository.setPing(id, ms, cc, persist = false) },
                    flush = { repository.flushProfiles() },

                    onFinished = { if (autoSortAfterTest) repository.sortByTestResults() },
                )
            },
        )
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.ping_real_all)) },
            onClick = {
                pingMenu = false
                PingCoordinator.start(
                    profiles = shown,
                    useRealDelay = true,
                    concurrency = realPingConcurrency,
                    delayUrl = delayTestUrl,
                    chainConfig = repository::chainProbeConfig,

                    clearPings = { repository.clearPings(it, persist = false) },
                    detectCountry = detectServerLocation,
                    onResult = { id, ms, cc -> repository.setPing(id, ms, cc, persist = false) },
                    flush = { repository.flushProfiles() },

                    onFinished = { if (autoSortAfterTest) repository.sortByTestResults() },
                )
            },
        )
    }
    val overflowItems: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit = {
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.subs_update_all)) },
            leadingIcon = { Icon(painterResource(Res.drawable.ic_schedule), null) },
            enabled = subscriptions.isNotEmpty() && !updating,
            onClick = {
                overflowOpen = false
                updating = true

                scope.launch(kotlinx.coroutines.Dispatchers.Default) {
                    val n = repository.updateAllSubscriptions()

                    if (autoTestAfterUpdate) {
                        val all = repository.profiles.value
                        repository.clearPings(all.map { it.id }, persist = false)
                        PingService.measureAll(
                            all,
                            useRealDelay = true,
                            concurrency = realPingConcurrency,
                            delayUrl = delayTestUrl,
                            chainConfig = repository::chainProbeConfig,
                            detectCountry = detectServerLocation,
                        ) { id, ms, cc ->
                            repository.setPing(id, ms, cc, persist = false)
                        }
                        repository.flushProfiles()
                        if (autoRemoveInvalidAfterTest) repository.sortByTestResults() // 3.8.27 beta: demote, never delete
                        if (autoSortAfterTest) repository.sortByTestResults()
                    }
                    updating = false
                    toastRes(Res.string.subs_updated, n)
                }
            },
        )
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.select_multiple)) },
            leadingIcon = { Icon(painterResource(Res.drawable.ic_check_circle), null) },
            enabled = shown.isNotEmpty(),
            onClick = {
                overflowOpen = false
                selecting = true
                selected = emptySet()
            },
        )
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.sort_by_results)) },
            leadingIcon = { Icon(painterResource(Res.drawable.ic_tune), null) },
            onClick = {
                overflowOpen = false
                repository.sortByTestResults()
            },
        )
        DropdownMenuItem(
            text = { Text(if (locationView) "نمای ساده (بدون گروه کشور)" else "نمای کشوری (گروه‌بندی بر اساس لوکیشن)") },
            leadingIcon = { Icon(painterResource(Res.drawable.ic_keyboard_arrow_down), null) },
            onClick = {
                overflowOpen = false
                locationView = !locationView
                repository.locationView = locationView
            },
        )
        HorizontalDivider()
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.del_duplicates)) },
            leadingIcon = { Icon(painterResource(Res.drawable.ic_delete), null) },
            onClick = {
                overflowOpen = false
                val n = repository.removeDuplicates()
                toastRes(Res.string.removed_count, n)
            },
        )
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.del_invalid)) },
            leadingIcon = { Icon(painterResource(Res.drawable.ic_delete), null) },
            onClick = {
                overflowOpen = false

                confirmDeleteInvalid = repository.invalidCount()
            },
        )
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.export_all)) },
            leadingIcon = { Icon(painterResource(Res.drawable.ic_ios_share), null) },
            onClick = {
                overflowOpen = false
                val payload = repository.exportAllPayloads()
                if (payload.isBlank()) {
                    toastRes(Res.string.nothing_to_export)
                } else {
                    platform.shareText(payload)
                }
            },
        )
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.del_all)) },
            leadingIcon = { Icon(painterResource(Res.drawable.ic_delete), null) },
            onClick = {
                overflowOpen = false
                confirmDeleteAll = true
            },
        )
    }

    Box(modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize().padding(top = contentPadding.calculateTopPadding())) {
            Spacer(Modifier.height(8.dp))
            if (bento) {
                dev.cluvex.zedsecure.ui.bento.BentoTopBar(title = stringResource(Res.string.nav_servers)) {
                    Box {
                        if (testing) {
                            dev.cluvex.zedsecure.ui.bento.BentoIconButton(
                                Res.drawable.ic_close,
                                stringResource(Res.string.ping_stop),
                                { PingCoordinator.cancel() },
                            )
                        } else {
                            dev.cluvex.zedsecure.ui.bento.BentoIconButton(
                                Res.drawable.ic_speed,
                                stringResource(Res.string.ping_test),
                                { pingMenu = true },
                                modifier = Modifier.tourTarget(TourTargets.SERVERS_PING),
                            )
                        }
                        DropdownMenu(
                            expanded = pingMenu,
                            onDismissRequest = { pingMenu = false },
                            shape = MaterialTheme.shapes.largeIncreased,
                        ) {
                            pingMenuItems()
                        }
                    }
                    Box {
                        dev.cluvex.zedsecure.ui.bento.BentoIconButton(
                            Res.drawable.ic_more_vert,
                            stringResource(Res.string.servers_actions),
                            { overflowOpen = true },
                            modifier = Modifier.tourTarget(TourTargets.SERVERS_MORE),
                        )
                        DropdownMenu(
                            expanded = overflowOpen,
                            onDismissRequest = { overflowOpen = false },
                            shape = MaterialTheme.shapes.largeIncreased,
                        ) {
                            overflowItems()
                        }
                    }
                    // Rdx: the add button lives at the bottom now, like the
                    // other themes (see the bottom-end MotifButton below).
                }
                if (servers.isNotEmpty()) {
                    dev.cluvex.zedsecure.ui.bento.BentoSearchField(
                        value = query,
                        onValueChange = { query = it },
                        placeholder = stringResource(Res.string.bento_search_servers),
                        modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 4.dp),
                    )
                }
            } else Row(
                Modifier.fillMaxWidth().padding(end = 14.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Box(Modifier.weight(1f)) {
                    PageHeader(
                        title = stringResource(Res.string.nav_servers),
                        subtitle = if (servers.isEmpty()) null
                        else stringResource(Res.string.servers_count, headerCount),

                        singleLine = true,
                    )
                }

                if (testing) {
                    IconButton(onClick = { PingCoordinator.cancel() }) {
                        Icon(
                            painterResource(Res.drawable.ic_close),
                            contentDescription = stringResource(Res.string.ping_stop),
                        )
                    }
                }

                if (openSubscription != null) {
                    if (updatingSubId == openSubscription.id) {
                        Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) {
                            CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                        }
                    } else {
                        IconButton(onClick = { updateSubscription(openSubscription) }, enabled = updatingSubId == null) {
                            Icon(
                                painterResource(Res.drawable.ic_sync),
                                contentDescription = stringResource(Res.string.subs_update),
                            )
                        }
                    }
                } else {
                    IconButton(onClick = { showRealDelayNote = true }) {
                        Icon(
                            painterResource(Res.drawable.ic_info),
                            contentDescription = stringResource(Res.string.real_delay_note_title),
                        )
                    }
                }
                IconButton(
                    onClick = { showSubs = true },
                    modifier = Modifier.tourTarget(TourTargets.SERVERS_SUBS),
                ) {
                    Icon(
                        painterResource(Res.drawable.ic_add_link),
                        contentDescription = stringResource(Res.string.subs_title),
                    )
                }
                Box {
                    IconButton(
                        onClick = { overflowOpen = true },
                        modifier = Modifier.tourTarget(TourTargets.SERVERS_MORE),
                    ) {
                        Icon(
                            painterResource(Res.drawable.ic_more_vert),
                            contentDescription = stringResource(Res.string.servers_actions),
                        )
                    }
                    DropdownMenu(
                        expanded = overflowOpen,
                        onDismissRequest = { overflowOpen = false },
                        shape = MaterialTheme.shapes.largeIncreased,
                    ) {
                        DropdownMenuItem(
                            text = { Text(stringResource(Res.string.subs_update_all)) },
                            leadingIcon = { Icon(painterResource(Res.drawable.ic_schedule), null) },
                            enabled = subscriptions.isNotEmpty() && !updating,
                            onClick = {
                                overflowOpen = false
                                updating = true

                                scope.launch(kotlinx.coroutines.Dispatchers.Default) {
                                    val n = repository.updateAllSubscriptions()

                                    if (autoTestAfterUpdate) {
                                        val all = repository.profiles.value
                                        repository.clearPings(all.map { it.id }, persist = false)
                                        PingService.measureAll(
                                            all,
                                            useRealDelay = true,
                                            concurrency = realPingConcurrency,
                                            delayUrl = delayTestUrl,
                                            chainConfig = repository::chainProbeConfig,
                                            detectCountry = detectServerLocation,
                                        ) { id, ms, cc ->
                                            repository.setPing(id, ms, cc, persist = false)
                                        }
                                        repository.flushProfiles()
                                        if (autoRemoveInvalidAfterTest) repository.sortByTestResults() // 3.8.27 beta: demote, never delete
                                        if (autoSortAfterTest) repository.sortByTestResults()
                                    }
                                    updating = false
                                    toastRes(Res.string.subs_updated, n)
                                }
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(Res.string.select_multiple)) },
                            leadingIcon = { Icon(painterResource(Res.drawable.ic_check_circle), null) },
                            enabled = shown.isNotEmpty(),
                            onClick = {
                                overflowOpen = false
                                selecting = true
                                selected = emptySet()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(Res.string.sort_by_results)) },
                            leadingIcon = { Icon(painterResource(Res.drawable.ic_tune), null) },
                            onClick = {
                                overflowOpen = false
                                repository.sortByTestResults()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(if (locationView) "نمای ساده (بدون گروه کشور)" else "نمای کشوری (گروه‌بندی بر اساس لوکیشن)") },
                            leadingIcon = { Icon(painterResource(Res.drawable.ic_keyboard_arrow_down), null) },
                            onClick = {
                                overflowOpen = false
                                locationView = !locationView
                                repository.locationView = locationView
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(Res.string.snispoof_add_title)) },
                            leadingIcon = { Icon(painterResource(Res.drawable.ic_bolt), null) },
                            onClick = {
                                overflowOpen = false
                                showSniSpoof = true
                            },
                        )
                        HorizontalDivider()
                        DropdownMenuItem(
                            text = { Text(stringResource(Res.string.del_duplicates)) },
                            leadingIcon = { Icon(painterResource(Res.drawable.ic_delete), null) },
                            onClick = {
                                overflowOpen = false
                                val n = repository.removeDuplicates()
                                toastRes(Res.string.removed_count, n)
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(Res.string.del_invalid)) },
                            leadingIcon = { Icon(painterResource(Res.drawable.ic_delete), null) },
                            onClick = {
                                overflowOpen = false

                                confirmDeleteInvalid = repository.invalidCount()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(Res.string.export_all)) },
                            leadingIcon = { Icon(painterResource(Res.drawable.ic_ios_share), null) },
                            onClick = {
                                overflowOpen = false
                                val payload = repository.exportAllPayloads()
                                if (payload.isBlank()) {
                                    toastRes(Res.string.nothing_to_export)
                                } else {
                                    platform.shareText(payload)
                                }
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(stringResource(Res.string.del_all)) },
                            leadingIcon = { Icon(painterResource(Res.drawable.ic_delete), null) },
                            onClick = {
                                overflowOpen = false
                                confirmDeleteAll = true
                            },
                        )
                    }
                }
            }

            pingProgress?.let { p ->
                Column(Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 6.dp)) {
                    Text(
                        stringResource(
                            if (p.real) Res.string.ping_progress_real else Res.string.ping_progress_tcp,
                            p.done,
                            p.total,
                        ),
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(4.dp))
                    LinearProgressIndicator(

                        progress = { if (p.total <= 0) 0f else (p.done.toFloat() / p.total).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }

            if (subscriptions.isEmpty() && bento) {
                Row(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)) {
                    dev.cluvex.zedsecure.ui.bento.BentoChip(
                        label = stringResource(Res.string.subs_title),
                        selected = false,
                        onClick = { showSubs = true },
                        modifier = Modifier.tourTarget(TourTargets.SERVERS_SUBS),
                    )
                }
            }
            // Rdx: "All"/"Manual" tabs are permanent; subs add themselves when imported.
            run {
                val counts = remember(servers) { servers.groupingBy { it.subscriptionId }.eachCount() }

                LaunchedEffect(showAllGroup) { if (!showAllGroup && groupIndex == 0) groupIndex = 1 }

                val groupRow = androidx.compose.foundation.lazy.rememberLazyListState()
                androidx.compose.foundation.lazy.LazyRow(
                    state = groupRow,
                    contentPadding = PaddingValues(horizontal = 20.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.fillMaxWidth().tourTarget(TourTargets.SERVERS_GROUPS)
                        .mouseDragScroll(groupRow),
                ) {
                    if (showAllGroup) {
                        item(key = "group-all") {
                            GroupTab(
                                label = stringResource(Res.string.group_all),
                                count = servers.size,
                                selected = groupIndex == 0,
                                onClick = { groupIndex = 0 },
                            )
                        }
                    }
                    item(key = "group-manual") {
                        GroupTab(
                            label = stringResource(Res.string.group_manual),
                            count = counts[""] ?: 0,
                            selected = groupIndex == 1,
                            onClick = { groupIndex = 1 },
                        )
                    }
                    if (bento) {
                        item(key = "group-subs") {
                            dev.cluvex.zedsecure.ui.bento.BentoChip(
                                label = stringResource(Res.string.subs_title),
                                selected = false,
                                onClick = { showSubs = true },
                                modifier = Modifier.tourTarget(TourTargets.SERVERS_SUBS),
                            )
                        }
                    }
                    itemsIndexed(subscriptions, key = { _, sub -> sub.id }) { index, sub ->
                        var menuOpen by remember { mutableStateOf(false) }
                        Box {
                            GroupTab(
                                label = sub.name,
                                count = counts[sub.id] ?: 0,
                                selected = groupIndex == index + 2,
                                onClick = { groupIndex = index + 2 },
                                onMenu = { menuOpen = true },
                            )
                            DropdownMenu(
                                expanded = menuOpen,
                                onDismissRequest = { menuOpen = false },
                                shape = MaterialTheme.shapes.largeIncreased,
                            ) {
                                DropdownMenuItem(
                                    text = { Text(stringResource(Res.string.subs_update)) },
                                    leadingIcon = { Icon(painterResource(Res.drawable.ic_sync), null) },
                                    enabled = updatingSubId == null,
                                    onClick = {
                                        menuOpen = false
                                        updateSubscription(sub)
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text(stringResource(Res.string.subs_edit)) },
                                    leadingIcon = { Icon(painterResource(Res.drawable.ic_description), null) },
                                    onClick = {
                                        menuOpen = false
                                        editSubscription = sub
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text(stringResource(Res.string.subs_title)) },
                                    leadingIcon = { Icon(painterResource(Res.drawable.ic_edit), null) },
                                    onClick = {
                                        menuOpen = false
                                        showSubs = true
                                    },
                                )
                            }
                        }
                    }
                }
            }

            androidx.compose.animation.AnimatedVisibility(visible = selecting) {
                Surface(
                    color = MaterialTheme.colorScheme.secondaryContainer,
                    contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                    shape = MaterialTheme.shapes.large,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 4.dp),
                ) {
                    Row(
                        Modifier.fillMaxWidth().padding(start = 14.dp, end = 4.dp, top = 4.dp, bottom = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            stringResource(Res.string.select_count, selected.size),
                            style = MaterialTheme.typography.titleSmall,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = {
                            selected = if (selected.size == shownIds.size) emptySet() else shownIds.toSet()
                        }) {
                            Text(
                                stringResource(
                                    if (selected.size == shownIds.size && shownIds.isNotEmpty()) {
                                        Res.string.select_none
                                    } else {
                                        Res.string.select_all
                                    },
                                ),
                            )
                        }
                        IconButton(
                            onClick = { moveSelectionTo = true },
                            enabled = selected.isNotEmpty() && subscriptions.isNotEmpty(),
                        ) {
                            Icon(
                                painterResource(Res.drawable.ic_add_link),
                                contentDescription = stringResource(Res.string.groups_move),
                            )
                        }
                        IconButton(
                            onClick = {
                                val payload = repository.exportPayloads(selected)
                                if (payload.isBlank()) {
                                    toastRes(Res.string.nothing_to_export)
                                } else {
                                    platform.shareText(payload)
                                }
                            },
                            enabled = selected.isNotEmpty(),
                        ) {
                            Icon(
                                painterResource(Res.drawable.ic_ios_share),
                                contentDescription = stringResource(Res.string.export_all),
                            )
                        }
                        IconButton(
                            onClick = { confirmDeleteSelection = true },
                            enabled = selected.isNotEmpty(),
                        ) {
                            Icon(
                                painterResource(Res.drawable.ic_delete),
                                contentDescription = stringResource(Res.string.action_delete),
                            )
                        }
                        IconButton(onClick = { selecting = false; selected = emptySet() }) {
                            Icon(
                                painterResource(Res.drawable.ic_close),
                                contentDescription = stringResource(Res.string.action_cancel),
                            )
                        }
                    }
                }
            }

            Spacer(Modifier.height(8.dp))

            val swipeLtr = LocalLayoutDirection.current == LayoutDirection.Ltr
            val swipeThreshold = with(LocalDensity.current) { 64.dp.toPx() }
            val groupSwipe = if (subscriptions.isEmpty()) {
                Modifier
            } else {
                Modifier.pointerInput(subscriptions.size, showAllGroup, swipeLtr) {
                    var travelled = 0f
                    detectHorizontalDragGestures(
                        onDragStart = { _: androidx.compose.ui.geometry.Offset -> travelled = 0f },
                        onDragEnd = {
                            val lowest = if (showAllGroup) 0 else 1
                            val highest = subscriptions.size + 1
                            val forward = if (swipeLtr) travelled <= -swipeThreshold else travelled >= swipeThreshold
                            val back = if (swipeLtr) travelled >= swipeThreshold else travelled <= -swipeThreshold
                            when {
                                forward -> groupIndex = (groupIndex + 1).coerceAtMost(highest)
                                back -> groupIndex = (groupIndex - 1).coerceAtLeast(lowest)
                            }
                        },
                    ) { _: androidx.compose.ui.input.pointer.PointerInputChange, delta: Float ->
                        travelled += delta
                    }
                }
            }

            if (shown.isEmpty()) {
                EmptyState(
                    Modifier.fillMaxSize().then(groupSwipe)
                        .padding(bottom = contentPadding.calculateBottomPadding()),
                )
            } else {
                val gridPadding = PaddingValues(
                    start = if (bento) 16.dp else 20.dp,
                    end = if (bento) 16.dp else 20.dp,
                    top = if (bento) 4.dp else 0.dp,
                    bottom = contentPadding.calculateBottomPadding() + if (bento) 16.dp else 88.dp,
                )

                val card: @Composable (VpnProfile, Int, Int, Boolean) -> Unit = { profile, position, count, inGroup ->
                    val shownName = if (inGroup) dev.cluvex.zedsecure.data.net.RdxNames.protocolPart(profile.name) else profile.name
                    val onCardClick = {
                        if (selecting) {
                            selected = if (profile.id in selected) selected - profile.id
                            else selected + profile.id
                        } else {
                            repository.setActive(profile.id)
                            onServerActivated()
                        }
                    }
                    val shareLink = runCatching { repository.shareLinkOf(profile) }.getOrNull()
                    val onShare = {
                        val pl = runCatching { repository.shareLinkOf(profile) }.getOrNull()
                        if (pl == null) platform.toast(lockedCannotShare) else platform.shareText(pl)
                    }
                    val onShareQr = {
                        qrTarget = runCatching { repository.shareLinkOf(profile) }.getOrNull()
                            ?.let { profile.name to it }
                    }
                    val onRename = { renameTarget = profile }
                    val onEdit = { editTarget = profile }
                    val onMoveGroup = { moveTarget = profile }
                    val onPingTcp: () -> Unit = {
                        scope.launch(kotlinx.coroutines.Dispatchers.Default) {
                            repository.clearPings(listOf(profile.id), persist = false)
                            val m = PingService.measureOne(profile, useRealDelay = false, all = profiles)
                            val ms = m.ms
                            val cc = if (ms > 0 && detectServerLocation) GeoLookup.countryFor(profile) else null
                            repository.setPing(profile.id, if (ms > 0) ms.toInt() else PingService.FAILED_PING, cc, approx = ms > 0 && m.approx)
                        }
                    }
                    val onPingReal: () -> Unit = {
                        scope.launch(kotlinx.coroutines.Dispatchers.Default) {
                            repository.clearPings(listOf(profile.id), persist = false)
                            val m = PingService.measureOne(
                                profile,
                                useRealDelay = true,
                                all = profiles,
                                url = delayTestUrl.ifBlank { dev.cluvex.zedsecure.data.net.NetworkInfoRepository.DELAY_TEST_URL },
                            )
                            val ms = m.ms
                            val cc = if (ms > 0 && detectServerLocation) GeoLookup.countryFor(profile) else null
                            repository.setPing(profile.id, if (ms > 0) ms.toInt() else PingService.FAILED_PING, cc, approx = ms > 0 && m.approx)
                        }
                    }
                    val onDelete = {
                        if (confirmRemove) deleteTarget = profile else repository.remove(profile.id)
                    }
                    val subscriptionName = subscriptions.firstOrNull { it.id == profile.subscriptionId }?.name
                    if (bento) {
                        val typeLabel = if (profile.isCustom) stringResource(Res.string.servers_custom_config) else profile.transportLabel
                        dev.cluvex.zedsecure.ui.bento.BentoServerRow(
                            name = shownName,
                            pingApprox = profile.pingApprox,
                            gaming = dev.cluvex.zedsecure.data.net.RdxNames.isGaming(profile.name),
                            detail = if (groupIndex == 0 && subscriptionName != null) {
                                typeLabel.removeSuffix(" · sing-box") + " · " + subscriptionName +
                                    if (typeLabel.endsWith(" · sing-box")) " · sing-box" else ""
                            } else {
                                typeLabel
                            },
                            country = dev.cluvex.zedsecure.domain.config.ProfileCountry.of(profile),
                            protocol = profile.protocol,
                            pingMs = profile.lastPingMs,
                            showPing = personalization.showServerPing,
                            active = profile.id == activeId,
                            selecting = selecting,
                            selected = profile.id in selected,
                            shape = if (twoColumns) dev.cluvex.zedsecure.ui.bento.BentoShapes.small()
                            else dev.cluvex.zedsecure.ui.bento.BentoShapes.row(position, count),
                            onClick = onCardClick,
                            modifier = if (twoColumns) Modifier.fillMaxHeight() else Modifier,
                        ) { close ->
                            ServerMenuItems(
                                profile = profile,
                                shareLink = shareLink,
                                onShare = onShare,
                                onShareQr = onShareQr,
                                onEdit = onEdit,
                                onRename = onRename,
                                onMoveGroup = onMoveGroup,
                                onPingTcp = onPingTcp,
                                onPingReal = onPingReal,
                                onDelete = onDelete,
                                close = close,
                            )
                        }
                    } else {
                        ServerCard(
                            modifier = if (twoColumns) Modifier.fillMaxHeight() else Modifier,
                            profile = profile,
                            active = profile.id == activeId,
                            personalization = personalization,
                            subscriptionName = subscriptionName,
                            marker = markers.resolveMarker(
                                profile.name,
                                (dev.cluvex.zedsecure.domain.config.ProfileCountry.fromName(profile.name) ?: profile.countryCode),
                                subscriptions.firstOrNull { it.id == profile.subscriptionId }?.url,
                            ),
                            selecting = selecting,
                            isSelected = profile.id in selected,
                            onClick = onCardClick,
                            shareLink = shareLink,
                            onShare = onShare,
                            onShareQr = onShareQr,
                            onRename = onRename,
                            onEdit = onEdit,
                            onMoveGroup = onMoveGroup,
                            onPingTcp = onPingTcp,
                            onPingReal = onPingReal,
                            onDelete = onDelete,
                            displayName = shownName,
                            showFlag = !inGroup,
                        )
                    }
                }

                val gridState = rememberLazyGridState()
                var order by remember { mutableStateOf(shown) }
                LaunchedEffect(shown) { order = shown }
                // The tour points at the first server card. A lazy grid does not
                // compose items that are off screen, so the card has to be
                // brought back before the tour can measure it.
                val tourCard = TourPins.currentTarget == TourTargets.SERVER_CARD
                LaunchedEffect(tourCard) {
                    if (tourCard && order.isNotEmpty()) {
                        runCatching { gridState.scrollToItem(0) }
                    }
                }
                val reorderState = rememberReorderableLazyGridState(gridState) { from, to ->

                    val fromIndex = order.indexOfFirst { it.id == from.key }
                    val toIndex = order.indexOfFirst { it.id == to.key }
                    if (fromIndex >= 0 && toIndex >= 0) {
                        order = order.toMutableList().apply { add(toIndex, removeAt(fromIndex)) }
                    }
                }
                Box(Modifier.fillMaxSize()) {
                    LazyVerticalGrid(
                        state = gridState,
                        columns = GridCells.Fixed(if (twoColumns) 2 else 1),
                        modifier = Modifier.fillMaxSize().then(groupSwipe),
                        contentPadding = gridPadding,
                        horizontalArrangement = Arrangement.spacedBy(if (bento) 8.dp else personalization.density.gapDp.dp),
                        verticalArrangement = Arrangement.spacedBy(if (bento && !twoColumns) 2.dp else if (bento) 8.dp else personalization.density.gapDp.dp),
                    ) {
                        if (bento && openSubscription != null) {
                            item(key = "provider-${openSubscription.id}", span = { GridItemSpan(maxLineSpan) }) {
                                dev.cluvex.zedsecure.ui.bento.BentoProviderCard(
                                    sub = openSubscription,
                                    serverCount = shown.size,
                                    updatedAgo = dev.cluvex.zedsecure.ui.bento.bentoUpdatedAgo(openSubscription.lastUpdated),
                                    updating = updatingSubId == openSubscription.id,
                                    onUpdate = { updateSubscription(openSubscription) },
                                    onManage = { showSubs = true },
                                    onOpenUrl = { platform.openUri(it) },
                                    modifier = Modifier.padding(bottom = 8.dp),
                                )
                            }
                        }
                        if (!bento && openSubscription != null) {
                            item(key = "provider-${openSubscription.id}", span = { GridItemSpan(maxLineSpan) }) {
                                // The Bento card itself, in every theme: the
                                // Material3 copy looked bare next to it (no
                                // motif, no count badge), so the themes share
                                // the one card now instead of each having its
                                // own. Bento.colors comes from LocalBentoStyle,
                                // which the theme provides for all designs.
                                dev.cluvex.zedsecure.ui.bento.BentoProviderCard(
                                    sub = openSubscription,
                                    serverCount = shown.size,
                                    updatedAgo = dev.cluvex.zedsecure.ui.bento.bentoUpdatedAgo(openSubscription.lastUpdated),
                                    updating = updatingSubId == openSubscription.id,
                                    onUpdate = { updateSubscription(openSubscription) },
                                    onManage = { showSubs = true },
                                    onOpenUrl = { platform.openUri(it) },
                                    modifier = Modifier.padding(bottom = 8.dp),
                                )
                            }
                        }
                        if (autoMembers.size >= 2) {
                            item(key = "auto-select", span = { GridItemSpan(maxLineSpan) }) {
                                AutoSelectCard(
                                    groupLabel = autoLabel,
                                    memberCount = autoMembers.size,
                                    active = activeId == autoId,
                                    live = autoLive,
                                    memberName = { id -> profiles.firstOrNull { it.id == id }?.name },
                                    onSelect = {
                                        repository.setActive(autoId)
                                        onServerActivated()
                                    },
                                    onDetails = { showAutoSheet = true },
                                    personalization = personalization,
                                    modifier = if (bento) Modifier.padding(bottom = 8.dp) else Modifier,
                                )
                            }
                        }
                        val needle = query.trim().lowercase()
                        val visibleOrder = if (needle.isEmpty()) order else order.filter { p ->
                            p.name.lowercase().contains(needle) || p.address.lowercase().contains(needle) ||
                                p.transportLabel.lowercase().contains(needle) || p.protocol.lowercase().contains(needle)
                        }
                        // 3.8.27 beta: location view. One collapsible row per country; tapping it
                        // shows that country's configs (protocol names only) with their pings.
                        if (locationView && needle.isEmpty()) {
                            val groups = dev.cluvex.zedsecure.data.net.PingQuality.groupByLocation(visibleOrder)
                            groups.forEach { g ->
                                val containsActive = g.members.any { it.id == activeId }
                                val isOpen = g.key in expandedGroups || (containsActive && g.key !in collapsedGroups)
                                item(key = "loc-${g.key}", span = { GridItemSpan(maxLineSpan) }) {
                                    LocationGroupHeader(
                                        group = g,
                                        expanded = isOpen,
                                        containsActive = containsActive,
                                        showPing = personalization.showServerPing,
                                        onToggle = {
                                            if (isOpen) {
                                                expandedGroups = expandedGroups - g.key
                                                collapsedGroups = collapsedGroups + g.key
                                            } else {
                                                expandedGroups = expandedGroups + g.key
                                                collapsedGroups = collapsedGroups - g.key
                                            }
                                        },
                                    )
                                }
                                if (isOpen) {
                                    gridItemsIndexed(g.members, key = { _, p -> p.id }) { position, profile ->
                                        Box(
                                            Modifier
                                                .then(if (twoColumns) Modifier.fillMaxHeight() else Modifier)
                                                .padding(start = if (twoColumns) 0.dp else 10.dp),
                                        ) {
                                            card(profile, position, g.members.size, true)
                                        }
                                    }
                                }
                            }
                        } else gridItemsIndexed(visibleOrder, key = { _, p -> p.id }) { position, profile ->
                            ReorderableItem(reorderState, key = profile.id) {
                                Box(

                                    Modifier
                                        .springEntrance(position, entranceStart, springIn)
                                        .then(if (twoColumns) Modifier.fillMaxHeight() else Modifier)

                                        .then(if (position == 0) Modifier.tourTarget(TourTargets.SERVER_CARD) else Modifier)
                                        .then(

                                            if (selecting || needle.isNotEmpty()) Modifier
                                            else Modifier.longPressDraggableHandle(
                                                onDragStopped = { repository.reorder(order.map { it.id }) },
                                            ),
                                        ),
                                ) {
                                    card(profile, position, visibleOrder.size, false)
                                }
                            }
                        }
                    }
                    GridScrollbar(
                        state = gridState,
                        modifier = Modifier
                            .align(Alignment.CenterEnd)
                            .fillMaxHeight()
                            .padding(
                                top = gridPadding.calculateTopPadding(),
                                bottom = gridPadding.calculateBottomPadding(),
                                end = 2.dp,
                            ),
                    )
                }
            }
        }

        androidx.compose.animation.AnimatedVisibility(
            visible = fanOpen,
            enter = androidx.compose.animation.fadeIn(),
            exit = androidx.compose.animation.fadeOut(),
            modifier = Modifier.align(Alignment.Center),
        ) {
            Box(
                Modifier
                    .fillMaxSize()
                    .background(MaterialTheme.colorScheme.scrim.copy(alpha = 0.32f))
                    .clickable(
                        interactionSource = remember { androidx.compose.foundation.interaction.MutableInteractionSource() },
                        indication = null,
                    ) { fanOpen = false },
            )
        }

        if (!bento) Column(
            horizontalAlignment = Alignment.End,
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = 20.dp, bottom = contentPadding.calculateBottomPadding() + 14.dp),
        ) {
            SpeedDialAction(
                visible = fanOpen,
                delayMs = 90,
                icon = Res.drawable.ic_edit,
                label = stringResource(Res.string.servers_add_manual),
            ) {
                fanOpen = false
                showManual = true
            }
            SpeedDialAction(
                visible = fanOpen,
                delayMs = 45,
                icon = Res.drawable.ic_content_paste,
                label = stringResource(Res.string.servers_add_clipboard),
            ) {
                fanOpen = false
                importFromClipboard(openGroupId)
            }
            SpeedDialAction(
                visible = fanOpen,
                delayMs = 0,
                icon = Res.drawable.ic_more_vert,
                label = stringResource(Res.string.servers_add_more),
            ) {
                fanOpen = false
                showAddSheet = true
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                val rotation by androidx.compose.animation.core.animateFloatAsState(
                    if (fanOpen) 45f else 0f, label = "fabRotation",
                )
                Surface(
                    shape = androidx.compose.material3.MaterialShapes.Clover4Leaf.toShape(),
                    color = MaterialTheme.colorScheme.primaryContainer,
                    contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    shadowElevation = 6.dp,
                    modifier = Modifier
                        .size(56.dp)
                        .tourTarget(TourTargets.SERVERS_ADD)
                        .combinedClickable(
                            interactionSource = remember { androidx.compose.foundation.interaction.MutableInteractionSource() },
                            indication = androidx.compose.material3.ripple(),
                            onClick = { showAddSheet = true },
                            onLongClick = { fanOpen = true },
                        ),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            painterResource(Res.drawable.ic_add),
                            stringResource(Res.string.servers_add),
                            modifier = Modifier.graphicsLayer { rotationZ = rotation },
                        )
                    }
                }
            }
        }

        // Bento: the add button sits at the bottom end, like the other
        // themes, in the same Clover4Leaf motif shape and 56.dp size as
        // the ping button opposite it.
        if (bento) {
            dev.cluvex.zedsecure.ui.bento.MotifButton(
                shape = androidx.compose.material3.MaterialShapes.Clover4Leaf,
                container = dev.cluvex.zedsecure.ui.bento.Bento.colors.lime,
                content = dev.cluvex.zedsecure.ui.bento.Bento.colors.onLime,
                icon = Res.drawable.ic_add,
                label = stringResource(Res.string.servers_add),
                onClick = { showAddSheet = true },
                onLongClick = { importFromClipboard("") },
                size = 56.dp,
                modifier = Modifier
                    .align(Alignment.BottomEnd)
                    .padding(end = 20.dp, bottom = contentPadding.calculateBottomPadding() + 14.dp)
                    .tourTarget(TourTargets.SERVERS_ADD),
            )
        }

        // Ping button lives on the opposite edge (right in RTL) so it is within thumb
        // reach and the bottom row reads as balanced against the add cluster.
        Surface(
            shape = androidx.compose.material3.MaterialShapes.Clover4Leaf.toShape(),
            color = MaterialTheme.colorScheme.secondaryContainer,
            contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
            shadowElevation = 6.dp,
            onClick = {
                if (testing) {
                    PingCoordinator.cancel()
                } else {
                    PingCoordinator.start(
                        profiles = shown,
                        useRealDelay = true,
                        concurrency = realPingConcurrency,
                        delayUrl = delayTestUrl,
                        chainConfig = repository::chainProbeConfig,
                        detectCountry = detectServerLocation,
                        clearPings = { repository.clearPings(it, persist = false) },
                        onResult = { id, ms, cc -> repository.setPing(id, ms, cc, persist = false) },
                        flush = { repository.flushProfiles() },

                        onFinished = { if (autoSortAfterTest) repository.sortByTestResults() },
                    )
                }
            },
            modifier = Modifier
                .align(Alignment.BottomStart)
                .padding(start = 20.dp, bottom = contentPadding.calculateBottomPadding() + 14.dp)
                .size(56.dp)
                .tourTarget(TourTargets.SERVERS_PING),
        ) {
            Box(contentAlignment = Alignment.Center, modifier = Modifier.fillMaxSize()) {
                Icon(
                    painterResource(if (testing) Res.drawable.ic_close else Res.drawable.ic_speed),
                    contentDescription = stringResource(Res.string.ping_test),
                )
            }
        }
    }

    ovpnPrompt?.let { prompt ->
        var username by remember(prompt) { mutableStateOf("") }
        var password by remember(prompt) { mutableStateOf("") }
        val save = {
            val text = prompt.text
            val name = prompt.name
            val user = username
            val pass = password
            ovpnPrompt = null
            scope.launch {
                repository.addOvpn(text, name = name, username = user, password = pass)
                    .onSuccess { platform.toast(getString(Res.string.servers_imported, 1)) }
                    .onFailure { toastImportFailure(it) }
            }
            Unit
        }
        AlertDialog(
            onDismissRequest = { ovpnPrompt = null },
            title = { Text(stringResource(Res.string.ovpn_credentials_title)) },
            text = {
                Column {
                    Text(stringResource(Res.string.ovpn_credentials_body, prompt.name))
                    Spacer(Modifier.height(12.dp))
                    OutlinedTextField(
                        value = username,
                        onValueChange = { username = it },
                        singleLine = true,
                        label = { Text(stringResource(Res.string.ovpn_username)) },
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        singleLine = true,
                        label = { Text(stringResource(Res.string.ovpn_password)) },
                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                        keyboardActions = KeyboardActions(onDone = { save() }),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = save) { Text(stringResource(Res.string.action_save)) }
            },
            dismissButton = {
                TextButton(onClick = { ovpnPrompt = null }) { Text(stringResource(Res.string.action_cancel)) }
            },
        )
    }

    if (showAddSheet) {
        AddServerSheet(
            onDismiss = { showAddSheet = false },
            onPasteLink = {
                showAddSheet = false
                importFromClipboard(openGroupId)
            },
            onImportFile = {
                showAddSheet = false
                importFromFile(openGroupId)
            },
            onScanQr = {
                showAddSheet = false
                platform.scanQrCode { text -> if (text != null) importScanned(text, openGroupId) }
            },
            onScanQrImage = {
                showAddSheet = false
                platform.scanQrFromImage { text -> if (text != null) importScanned(text, openGroupId) }
            },
            onManual = {
                showAddSheet = false
                showManual = true
            },
            onCustom = {
                showAddSheet = false
                showCustomJson = true
            },
            onPsiphon = {
                showAddSheet = false
                showPsiphon = true
            },
            onDnsTunnel = {
                showAddSheet = false
                showDnsTunnel = true
            },
            onMasterDns = {
                showAddSheet = false
                showMasterDns = true
            },
            onOpenConnect = {
                showAddSheet = false
                showOpenConnect = true
            },
            onIkev2 = {
                showAddSheet = false
                showIkev2 = true
            },
            onSstp = {
                showAddSheet = false
                showSstp = true
            },
            onSstpList = {
                showAddSheet = false
                importSstpServers()
            },
            onSsh = {
                showAddSheet = false
                showSsh = true
            },
            onWarp = {
                showAddSheet = false
                showWarp = true
            },
            onSniSpoof = {
                showAddSheet = false
                showSniSpoof = true
            },
            // Null hides the entry; non-null shows it. The gate lives
            // here, not in AddServerSheet, so the sheet stays dumb.
            // Android always offers the entry; desktop does not ship
            // the Aether binary, so the row hides there.
            onAether = if (!LocalPlatform.current.isComputer) {
                {
                    showAddSheet = false
                    showAether = true
                }
            } else null,
            onSubscription = {
                showAddSheet = false
                showSubs = true
            },
            onFirefox = {
                showAddSheet = false
                importFirefoxTunnels()
            },
            onPreset = {
                showAddSheet = false
                importPresetConfigs()
            },
            onServerPreset = {
                showAddSheet = false
                importServerConfigs()
            },
        )
    }

    if (showWarp) {
        WarpDialog(
            onDismiss = { showWarp = false },
            onRegistered = { link ->
                showWarp = false
                repository.importText(link)
                    .onSuccess { toastRes(Res.string.warp_added) }
                    .onFailure { toastImportFailure(it) }
            },
        )
    }

    if (showPsiphon) {
        PsiphonSheet(
            onDismiss = { showPsiphon = false },
            onSave = { name, settings ->
                showPsiphon = false
                repository.addPsiphon(settings, name)
                onServerActivated()
            },
        )
    }

    if (showManual) {
        ManualConfigSheet(
            onDismiss = { showManual = false },
            onSave = { link ->
                showManual = false
                repository.importText(link, subscriptionId = openGroupId)
                    .onSuccess { toastRes(Res.string.servers_imported, it) }
                    .onFailure { toastImportFailure(it) }
            },
        )
    }

    if (showDnsTunnel) {
        DnsTunnelSheet(
            onDismiss = { showDnsTunnel = false },
            onSave = { name, settings ->
                showDnsTunnel = false
                repository.addDnsTunnel(settings, name)
                onServerActivated()
            },
        )
    }

    if (showMasterDns) {
        MasterDnsSheet(
            onDismiss = { showMasterDns = false },
            onSave = { name, settings ->
                showMasterDns = false
                repository.addMasterDns(settings, name)
                onServerActivated()
            },
        )
    }

    if (showOpenConnect) {
        OpenConnectSheet(
            onDismiss = { showOpenConnect = false },
            onSave = { name, settings ->
                showOpenConnect = false
                repository.addOpenConnect(settings, name)
                onServerActivated()
            },
        )
    }

    if (showIkev2) {
        Ikev2Sheet(
            onDismiss = { showIkev2 = false },
            onSave = { name, settings ->
                showIkev2 = false
                repository.addIkev2(settings, name)
                onServerActivated()
            },
        )
    }

    if (showSstp) {
        SstpSheet(
            onDismiss = { showSstp = false },
            onSave = { name, settings ->
                showSstp = false
                repository.addSstp(settings, name)
                onServerActivated()
            },
        )
    }

    if (showSsh) {
        SshSheet(
            onDismiss = { showSsh = false },
            onSave = { name, settings ->
                showSsh = false
                repository.addSsh(settings, name)
                onServerActivated()
            },
        )
    }

    if (showAether) {
        AetherSheet(
            onDismiss = { showAether = false },
            // Below API 29 the sheet shows its unavailable note and
            // disables the button instead of attempting a run; the
            // engine refuses Aether below API 29 as well.
            onAutoConnect = if (LocalPlatform.current.supportsAether) onAetherAuto else null,
            onSave = { name, settings ->
                showAether = false
                // Mirrors the other sheets' save flow (addX + activate),
                // then goes one step further like a server-card tap
                // (setActive + onServerActivated): with a tunnel already
                // running this restarts onto the new Aether profile.
                // With none running, onServerActivated alone would only
                // arm Aether for the Home connect button, so the
                // start-when-idle hook below starts the tunnel right
                // away — that is what makes this one tap.
                val saved = repository.addAether(settings, name)
                repository.setActive(saved.id)
                onServerActivated()
                onAetherConnect?.invoke()
            },
            onManualClick = {
                showAether = false
                showAetherManual = true
            },
        )
    }

    if (showAetherManual) {
        AetherManualSheet(
            onDismiss = { showAetherManual = false },
            onScan = onAetherScan,
            onSave = { name, settings ->
                showAetherManual = false
                // Same one-tap finish as the automatic sheet: save, make
                // active, and start right away.
                val saved = repository.addAether(settings, name)
                repository.setActive(saved.id)
                onServerActivated()
                onAetherConnect?.invoke()
            },
        )
    }

    if (showSniSpoof) {
        SniSpoofSheet(
            candidates = spoofCandidates,
            onDismiss = { showSniSpoof = false },
            onSave = { name, settings ->
                showSniSpoof = false
                repository.addSniSpoof(settings, name)
                onServerActivated()
            },
        )
    }

    editSubscription?.let { target ->
        SubscriptionEditDialog(
            target = target,
            repository = repository,
            onDismiss = { editSubscription = null },
        )
    }

    if (showSubs) {
        SubscriptionsSheet(
            repository = repository,
            onDismiss = { showSubs = false },
        )
    }

    if (showCustomJson) {
        RawJsonSheet(
            title = stringResource(Res.string.servers_add_custom),
            initial = "",
            onDismiss = { showCustomJson = false },
            onSave = { text ->
                repository.importText(text, subscriptionId = openGroupId).fold(
                    onSuccess = { count ->
                        if (count > 0) {
                            toastRes(Res.string.servers_imported, count)
                            showCustomJson = false
                            null
                        } else {
                            customJsonInvalid
                        }
                    },
                    onFailure = { it.message?.take(160)?.ifBlank { null } ?: customJsonInvalid },
                )
            },
            allowList = true,
        )
    }

    if (obfuscateCandidates.isNotEmpty()) {
        val pending = obfuscateCandidates
        AlertDialog(
            onDismissRequest = { obfuscateCandidates = emptyList() },
            title = { Text(stringResource(Res.string.wg_obfuscate_title)) },
            text = { Text(stringResource(Res.string.wg_obfuscate_body, pending.size)) },
            confirmButton = {
                TextButton(onClick = {
                    val n = repository.enableWireguardObfuscation(pending)
                    obfuscateCandidates = emptyList()
                    toastRes(Res.string.wg_obfuscate_done, n)
                }) { Text(stringResource(Res.string.wg_obfuscate_enable)) }
            },
            dismissButton = {
                TextButton(onClick = { obfuscateCandidates = emptyList() }) {
                    Text(stringResource(Res.string.wg_obfuscate_keep))
                }
            },
        )
    }

    qrTarget?.let { (qrTitle, qrText) ->
        dev.cluvex.zedsecure.ui.components.QrDialog(
            title = qrTitle,
            text = qrText,
            copyLabel = stringResource(Res.string.action_copy),
            shareLabel = stringResource(Res.string.action_share),
            closeLabel = stringResource(Res.string.action_close),
            unsupportedLabel = stringResource(Res.string.qr_too_large),
            onCopy = { platform.copyToClipboard(qrText); toastRes(Res.string.copied) },
            onShare = { platform.shareText(qrText) },
            onDismiss = { qrTarget = null },
        )
    }

    editTarget?.let { target ->
        val singBoxFormLink = remember(target.id, editAsJson) { if (editAsJson) null else singBoxFormLinkOf(target) }
        when {
            singBoxFormLink != null -> {
                ManualConfigSheet(
                    initialSingBoxLink = singBoxFormLink,
                    onEditJson = { editAsJson = true },
                    onDismiss = { editTarget = null },
                    onSave = { link ->
                        val updated = runCatching {
                            VpnProfile.fromAnyLink(
                                link = link,
                                id = target.id,
                                addedAt = target.addedAt,
                                subscriptionId = target.subscriptionId,
                            )
                        }.getOrNull()
                        if (updated == null) {
                            toastRes(Res.string.config_invalid)
                        } else {
                            repository.update(updated.copy(lastPingMs = target.lastPingMs, countryCode = target.countryCode))
                            toastRes(Res.string.saved)
                        }
                        editTarget = null
                    },
                )
            }
            target.isSingBox && target.standardLink == null || target.isSingBoxConfig -> {
                val source = target.source
                RawJsonSheet(
                    title = stringResource(Res.string.singbox_json_title),
                    initial = when (source) {
                        is dev.cluvex.zedsecure.domain.config.ProfileSource.SingBox -> source.json
                        is dev.cluvex.zedsecure.domain.config.ProfileSource.SingBoxConfig -> source.json
                        else -> ""
                    },
                    onDismiss = { editTarget = null },
                    onSave = { text ->
                        repository.updateSingBox(target.id, text).fold(
                            onSuccess = {
                                toastRes(Res.string.saved)
                                editTarget = null
                                null
                            },
                            onFailure = { it.message?.take(160)?.ifBlank { null } ?: singBoxJsonInvalid },
                        )
                    },
                    flavour = JsonFlavour.SingBox,
                )
            }
            target.isCustom -> {
                RawJsonSheet(
                    title = stringResource(Res.string.custom_json_title),
                    initial = target.rawPayload().orEmpty(),
                    onDismiss = { editTarget = null },
                    onSave = { text ->
                        repository.updateRawJson(target.id, text).fold(
                            onSuccess = {
                                toastRes(Res.string.saved)
                                editTarget = null
                                null
                            },
                            onFailure = { it.message?.take(160)?.ifBlank { null } ?: customJsonInvalid },
                        )
                    },
                )
            }

            target.isAether -> {
                AetherManualSheet(
                    initial = target.aetherSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onScan = onAetherScan,
                    onSave = { name, settings ->
                        // Edit in place: addAether with the same id keeps
                        // the profile's place, history and pinned peer
                        // (unless the editor cleared it).
                        repository.addAether(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isPsiphon -> {
                PsiphonSheet(
                    initial = target.psiphonSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.addPsiphon(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isDnsTunnel -> {
                DnsTunnelSheet(
                    initial = target.dnsTunnelSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->

                        repository.addDnsTunnel(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isMasterDns -> {
                MasterDnsSheet(
                    initial = target.masterDnsSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.addMasterDns(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isOpenConnect -> {
                OpenConnectSheet(
                    initial = target.openConnectSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.addOpenConnect(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isIkev2 -> {
                Ikev2Sheet(
                    initial = target.ikev2Settings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.addIkev2(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isSniSpoof -> {
                SniSpoofSheet(
                    candidates = spoofCandidates,
                    initial = target.sniSpoofSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.addSniSpoof(settings, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isProxyChain -> {
                ProxyChainSheet(
                    candidates = chainCandidates,
                    initialName = target.name,
                    initialMemberIds = target.proxyChainSettings().orEmpty(),
                    onDismiss = { editTarget = null },
                    onSave = { name, memberIds ->
                        repository.addProxyChain(memberIds, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isCrossChain -> {
                val (inId, outId) = target.crossChainSettings() ?: ("" to "")
                CrossChainSheet(
                    exits = crossExits,
                    carriers = crossCarriers,
                    pairError = crossPairError,
                    initialName = target.name,
                    initialInnerId = inId,
                    initialOuterId = outId,
                    onDismiss = { editTarget = null },
                    onSave = { name, innerId, outerId ->
                        repository.addCrossChain(innerId, outerId, name, id = target.id)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isSsh -> {
                SshSheet(
                    initial = target.sshSettings(),
                    initialName = target.name,
                    onDismiss = { editTarget = null },
                    onSave = { name, settings ->
                        repository.update(
                            VpnProfile.fromSsh(settings = settings, id = target.id, addedAt = target.addedAt, name = name),
                        )
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            target.isFoxy -> {
                FoxyEditSheet(
                    profile = target,
                    onDismiss = { editTarget = null },
                    onSave = { updated ->
                        repository.update(updated)
                        toastRes(Res.string.saved)
                        editTarget = null
                    },
                )
            }
            else -> {
                val parsed = remember(target.id) { target.linkServer }
                if (parsed == null) {
                    LaunchedEffect(target.id) {
                        toastRes(Res.string.edit_unsupported)
                        editTarget = null
                    }
                } else {
                    ManualConfigSheet(
                        initial = parsed,
                        onDismiss = { editTarget = null },
                        onSave = { link ->
                            val updated = runCatching {
                                VpnProfile.fromAnyLink(
                                    link = link,
                                    id = target.id,
                                    addedAt = target.addedAt,
                                    subscriptionId = target.subscriptionId,
                                )
                            }.getOrNull()
                            if (updated == null) {
                                toastRes(Res.string.config_invalid)
                            } else {
                                repository.update(updated.copy(lastPingMs = target.lastPingMs))
                                toastRes(Res.string.saved)
                            }
                            editTarget = null
                        },
                    )
                }
            }
        }
    }

    renameTarget?.let { target ->
        var name by remember(target.id) { mutableStateOf(target.name) }
        val save = {
            repository.rename(target.id, name.trim().ifBlank { target.name })
            renameTarget = null
        }
        AlertDialog(
            onDismissRequest = { renameTarget = null },
            title = { Text(stringResource(Res.string.servers_rename)) },
            text = {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                    keyboardActions = KeyboardActions(onDone = { save() }),
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                TextButton(onClick = save) { Text(stringResource(Res.string.action_save)) }
            },
            dismissButton = {
                TextButton(onClick = { renameTarget = null }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }

    confirmDeleteInvalid?.let { count ->
        AlertDialog(
            onDismissRequest = { confirmDeleteInvalid = null },
            icon = { Icon(painterResource(Res.drawable.ic_delete), null) },
            title = { Text(stringResource(Res.string.del_invalid)) },
            text = { Text(stringResource(Res.string.del_invalid_confirm, count)) },
            confirmButton = {
                TextButton(
                    enabled = count > 0,
                    onClick = {
                        confirmDeleteInvalid = null
                        toastRes(Res.string.removed_count, repository.removeInvalid())
                    },
                ) { Text(stringResource(Res.string.action_delete)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteInvalid = null }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }

    if (confirmDeleteAll) {
        AlertDialog(
            onDismissRequest = { confirmDeleteAll = false },
            icon = { Icon(painterResource(Res.drawable.ic_delete), null) },
            title = { Text(stringResource(Res.string.del_all)) },
            text = { Text(stringResource(Res.string.del_all_confirm)) },
            confirmButton = {
                TextButton(onClick = {
                    confirmDeleteAll = false

                    val removed = servers.size
                    repository.removeAll { !it.isLocked }
                    toastRes(Res.string.removed_count, removed)
                }) { Text(stringResource(Res.string.action_delete)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteAll = false }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }

    if (moveSelectionTo) {
        AlertDialog(
            onDismissRequest = { moveSelectionTo = false },
            title = { Text(stringResource(Res.string.groups_move)) },
            text = {
                Column {
                    listOf("" to stringResource(Res.string.groups_manual)).plus(
                        subscriptions.map { it.id to it.name },
                    ).forEach { (id, label) ->
                        TextButton(
                            onClick = {
                                val moved = selected.size
                                repository.moveToGroup(selected, id)
                                moveSelectionTo = false
                                selecting = false
                                selected = emptySet()
                                toastRes(Res.string.select_moved, moved)
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(label, modifier = Modifier.weight(1f))
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { moveSelectionTo = false }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }

    if (confirmDeleteSelection) {
        AlertDialog(
            onDismissRequest = { confirmDeleteSelection = false },
            title = { Text(stringResource(Res.string.action_delete)) },
            text = { Text(stringResource(Res.string.select_delete_confirm, selected.size)) },
            confirmButton = {
                TextButton(onClick = {
                    val n = selected.size
                    repository.removeAll(selected)
                    confirmDeleteSelection = false
                    selecting = false
                    selected = emptySet()
                    toastRes(Res.string.removed_count, n)
                }) { Text(stringResource(Res.string.action_delete)) }
            },
            dismissButton = {
                TextButton(onClick = { confirmDeleteSelection = false }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }

    moveTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { moveTarget = null },
            title = { Text(stringResource(Res.string.groups_move)) },
            text = {
                Column {
                    listOf("" to stringResource(Res.string.groups_manual)).plus(
                        subscriptions.map { it.id to it.name },
                    ).forEach { (id, label) ->
                        TextButton(
                            onClick = {
                                repository.moveToGroup(target.id, id)
                                moveTarget = null
                            },
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(
                                label,
                                modifier = Modifier.weight(1f),
                                fontWeight = if (target.subscriptionId == id) FontWeight.Bold else FontWeight.Normal,
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { moveTarget = null }) { Text(stringResource(Res.string.action_cancel)) }
            },
        )
    }

    deleteTarget?.let { target ->
        AlertDialog(
            onDismissRequest = { deleteTarget = null },
            icon = { Icon(painterResource(Res.drawable.ic_delete), null) },
            title = { Text(stringResource(Res.string.servers_delete_confirm_title)) },
            text = { Text(stringResource(Res.string.servers_delete_confirm_body, target.name)) },
            confirmButton = {
                TextButton(onClick = {
                    repository.remove(target.id)
                    deleteTarget = null
                }) { Text(stringResource(Res.string.action_delete)) }
            },
            dismissButton = {
                TextButton(onClick = { deleteTarget = null }) {
                    Text(stringResource(Res.string.action_cancel))
                }
            },
        )
    }
}

@Composable
private fun GroupTab(
    label: String,
    count: Int,
    selected: Boolean,
    onClick: () -> Unit,
    onMenu: (() -> Unit)? = null,
) {
    if (dev.cluvex.zedsecure.ui.bento.Bento.active) {
        dev.cluvex.zedsecure.ui.bento.BentoChip(
            label = label,
            selected = selected,
            onClick = onClick,
            onLongClick = onMenu,
            trailing = count.toString(),
            modifier = if (onMenu != null) Modifier.onSecondaryClick(onMenu) else Modifier,
        )
        return
    }
    Surface(
        shape = RoundedCornerShape(50),
        color = if (selected) MaterialTheme.colorScheme.primary
        else MaterialTheme.colorScheme.surfaceContainerHighest,
        modifier = Modifier
            .clip(RoundedCornerShape(50))
            .combinedClickable(onClick = onClick, onLongClick = onMenu)
            .then(if (onMenu != null) Modifier.onSecondaryClick(onMenu) else Modifier),
    ) {
        Text(
            text = "$label  $count",
            style = MaterialTheme.typography.labelLarge,
            fontWeight = FontWeight.SemiBold,
            color = if (selected) MaterialTheme.colorScheme.onPrimary
            else MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
        )
    }
}

@Composable
private fun ServerCard(
    profile: VpnProfile,
    active: Boolean,
    subscriptionName: String?,
    marker: String? = null,
    onClick: () -> Unit,
    onLongClick: () -> Unit = {},
    onShare: () -> Unit,
    onShareQr: () -> Unit,

    shareLink: String?,
    onRename: () -> Unit,
    onEdit: () -> Unit,

    onMoveGroup: (() -> Unit)? = null,

    selecting: Boolean = false,
    isSelected: Boolean = false,
    onPingTcp: () -> Unit,
    onPingReal: () -> Unit,
    onDelete: () -> Unit,
    personalization: Personalization = Personalization.Default,
    modifier: Modifier = Modifier,
    /** 3.8.27 beta: inside a location group only the protocol part of the name is shown. */
    displayName: String = profile.name,
    showFlag: Boolean = true,
) {
    var menuOpen by remember { mutableStateOf(false) }
    val container = if (active) {
        personalization.serverActiveColor ?: MaterialTheme.colorScheme.primaryContainer
    } else {
        personalization.serverCardColor ?: MaterialTheme.colorScheme.surfaceContainerHigh
    }

    val onContainer = when {
        active && personalization.serverActiveColor != null -> personalization.serverActiveColor.readableOn()
        !active && personalization.serverCardColor != null -> personalization.serverCardColor.readableOn()
        else -> MaterialTheme.colorScheme.onSurface
    }
    val vPad = personalization.density.cardVerticalDp.dp
    Surface(
        shape = RoundedCornerShape(personalization.cornerStyle.serverCardDp.dp),
        color = if (selecting && isSelected) MaterialTheme.colorScheme.secondaryContainer else container,
        contentColor = if (selecting && isSelected) MaterialTheme.colorScheme.onSecondaryContainer else onContainer,

        border = if (selecting && isSelected) {
            androidx.compose.foundation.BorderStroke(2.dp, MaterialTheme.colorScheme.primary)
        } else {
            null
        },

        modifier = modifier.fillMaxWidth().combinedClickable(
            onClick = onClick,
            onLongClick = onLongClick,
        ),
    ) {
        Row(
            Modifier.fillMaxWidth().padding(start = 14.dp, end = 4.dp, top = vPad, bottom = vPad),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (!marker.isNullOrBlank() && (dev.cluvex.zedsecure.domain.config.ProfileCountry.fromName(profile.name) ?: profile.countryCode) == null) {
                        Text(
                            text = marker,
                            style = MaterialTheme.typography.titleMedium,
                            color = onContainer,
                            maxLines = 1,
                        )
                        Spacer(Modifier.width(6.dp))
                    }
                    Text(
                        text = displayName,
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = onContainer,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false),
                    )
                    if (dev.cluvex.zedsecure.data.net.RdxNames.isGaming(profile.name)) {
                        Spacer(Modifier.width(6.dp))
                        GamingTag()
                    }
                    (dev.cluvex.zedsecure.domain.config.ProfileCountry.fromName(profile.name) ?: profile.countryCode)?.takeIf { showFlag }?.let { code ->
                        Spacer(Modifier.width(6.dp))
                        FlagBadge(countryCode = code, size = 18.dp)
                    }
                }
                val subtle = onContainer.copy(alpha = 0.72f)

                val typeLabel = if (profile.isCustom) {
                    stringResource(Res.string.servers_custom_config)
                } else {
                    profile.transportLabel
                }

                Text(
                    text = buildString {
                        append(typeLabel)
                        if (profile.address.isNotBlank() && profile.address != "-") {
                            append("  •  ")
                            append(profile.address)
                            if (profile.port > 0) append(":${profile.port}")
                        }
                        if (subscriptionName != null) append("  •  $subscriptionName")
                    },
                    style = MaterialTheme.typography.bodySmall,
                    fontFamily = if (personalization.monospaceAddress) FontFamily.Monospace else null,
                    color = subtle,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (personalization.showServerUsage && (profile.bytesDown > 0 || profile.bytesUp > 0)) {
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = stringResource(
                            Res.string.servers_usage,
                            formatBytes(profile.bytesDown),
                            formatBytes(profile.bytesUp),
                        ),
                        style = MaterialTheme.typography.labelSmall,
                        color = subtle.copy(alpha = 0.6f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            profile.lastPingMs?.takeIf { personalization.showServerPing }?.let { ping ->

                Text(
                    text = pingLabel(ping, profile.pingApprox),
                    style = MaterialTheme.typography.labelSmall,
                    fontWeight = FontWeight.Bold,

                    color = pingColor(ping, container),
                )
                Spacer(Modifier.width(4.dp))
            }
            if (active) {
                Icon(
                    painterResource(Res.drawable.ic_check_circle),
                    contentDescription = stringResource(Res.string.config_active),
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(20.dp),
                )
            }
            Box {
                IconButton(onClick = { menuOpen = true }) {
                    Icon(
                        painterResource(Res.drawable.ic_more_vert),
                        contentDescription = stringResource(Res.string.servers_actions),
                    )
                }
                DropdownMenu(
                    expanded = menuOpen,
                    onDismissRequest = { menuOpen = false },
                    shape = MaterialTheme.shapes.largeIncreased,
                ) {
                    ServerMenuItems(
                        profile = profile,
                        shareLink = shareLink,
                        onShare = onShare,
                        onShareQr = onShareQr,
                        onEdit = onEdit,
                        onRename = onRename,
                        onMoveGroup = onMoveGroup,
                        onPingTcp = onPingTcp,
                        onPingReal = onPingReal,
                        onDelete = onDelete,
                        close = { menuOpen = false },
                    )
                }
            }
        }
    }
}

@Composable
private fun SpeedDialAction(
    visible: Boolean,
    delayMs: Int,
    icon: DrawableResource,
    label: String,
    onClick: () -> Unit,
) {
    androidx.compose.animation.AnimatedVisibility(
        visible = visible,
        enter = androidx.compose.animation.fadeIn(androidx.compose.animation.core.tween(200, delayMs)) +
            androidx.compose.animation.scaleIn(
                androidx.compose.animation.core.tween(200, delayMs),
                initialScale = 0.6f,
                transformOrigin = androidx.compose.ui.graphics.TransformOrigin(1f, 0.5f),
            ),
        exit = androidx.compose.animation.fadeOut() +
            androidx.compose.animation.scaleOut(targetScale = 0.6f),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Surface(
                shape = MaterialTheme.shapes.small,
                color = MaterialTheme.colorScheme.surfaceContainerHighest,
                shadowElevation = 2.dp,
            ) {
                Text(
                    label,
                    style = MaterialTheme.typography.labelLarge,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                )
            }
            Surface(
                shape = CircleShape,
                color = MaterialTheme.colorScheme.secondaryContainer,
                contentColor = MaterialTheme.colorScheme.onSecondaryContainer,
                shadowElevation = 4.dp,
                modifier = Modifier.size(44.dp).clickable(onClick = onClick),
            ) {
                Box(contentAlignment = Alignment.Center) {
                    Icon(painterResource(icon), contentDescription = label, modifier = Modifier.size(22.dp))
                }
            }
        }
    }
}

@Composable
private fun AddServerSheet(
    onDismiss: () -> Unit,
    onPasteLink: () -> Unit,
    onImportFile: () -> Unit,
    onScanQr: () -> Unit,
    onScanQrImage: () -> Unit,
    onManual: () -> Unit,
    onCustom: () -> Unit,
    onPsiphon: () -> Unit,
    onDnsTunnel: () -> Unit,
    onMasterDns: () -> Unit,
    onOpenConnect: () -> Unit,
    onIkev2: () -> Unit,
    onSstp: () -> Unit,
    onSstpList: () -> Unit,
    onSsh: () -> Unit,
    onWarp: () -> Unit,
    onSniSpoof: () -> Unit,
    // Null hides the Aether entry (unsupported device / unwired platform).
    onAether: (() -> Unit)? = null,
    onSubscription: () -> Unit,
    onPreset: () -> Unit,
    onServerPreset: () -> Unit,
    onFirefox: () -> Unit,
) {
    val sheetScroll = rememberScrollState()
    var rdxGroupY by remember { mutableStateOf(0f) }
    var sheetColumnRootY by remember { mutableStateOf(0f) }
    val sheetDensity = LocalDensity.current
    // The tour's RDX step points at the free rows further down this sheet.
    // The tour's own bring-into-view only nudges them to the very bottom edge
    // of the screen, where its caption covers them and they read as cut off,
    // so when that step becomes current the sheet scrolls the whole RDX group
    // into view itself, header first.
    LaunchedEffect(dev.cluvex.zedsecure.ui.onboarding.TourPins.currentTarget) {
        if (dev.cluvex.zedsecure.ui.onboarding.TourPins.currentTarget ==
            dev.cluvex.zedsecure.ui.onboarding.TourTargets.SERVERS_RDX_CF
        ) {
            kotlinx.coroutines.delay(500)
            if (rdxGroupY > 0f) {
                val target = (rdxGroupY - with(sheetDensity) { 6.dp.toPx() }).toInt().coerceAtLeast(0)
                runCatching { sheetScroll.animateScrollTo(target) }
            }
        }
    }
    ModalBottomSheet(onDismissRequest = onDismiss) {
        Box(Modifier.fillMaxWidth()) {
            Column(
                Modifier
                    .fillMaxWidth()
                    .onGloballyPositioned { sheetColumnRootY = it.positionInRoot().y }
                    .verticalScroll(sheetScroll)
                    .padding(bottom = 26.dp),
            ) {
                Text(
                    stringResource(Res.string.servers_add),
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier.padding(horizontal = 22.dp, vertical = 8.dp),
                )
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.tertiaryContainer,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp),
                ) {
                    Row(Modifier.padding(horizontal = 14.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                        FreeBadge()
                        Spacer(Modifier.width(10.dp))
                        Text(
                            stringResource(Res.string.add_free_hint),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onTertiaryContainer,
                        )
                    }
                }

                OptionGroup(Res.string.add_group_import)
                Option(Res.drawable.ic_content_paste, Res.string.servers_add_clipboard, onPasteLink)
                Option(Res.drawable.ic_description, Res.string.servers_add_file, onImportFile)

                if (LocalPlatform.current.supportsQrScan) {
                    Option(Res.drawable.ic_qr_code_2, Res.string.servers_add_scan_qr, onScanQr)
                }
                Option(Res.drawable.ic_add_link, Res.string.servers_add_scan_image, onScanQrImage)
                Option(Res.drawable.ic_edit, Res.string.servers_add_manual, onManual)
                Option(Res.drawable.ic_description, Res.string.servers_add_custom, onCustom)

                

                
                OptionGroup(
                    Res.string.add_group_rdx,
                    modifier = Modifier.onGloballyPositioned {
                        rdxGroupY = it.positionInRoot().y - sheetColumnRootY + sheetScroll.value
                    },
                )
                Option(Res.drawable.ic_public, Res.string.foxy_add_title, onFirefox, free = true)
                Option(
                    Res.drawable.ic_bolt,
                    Res.string.preset_add,
                    onPreset,
                    free = true,
                    modifier = Modifier.tourTargetInPage(dev.cluvex.zedsecure.ui.onboarding.TourTargets.SERVERS_RDX_CF),
                )
                Option(Res.drawable.ic_public, Res.string.server_preset_add, onServerPreset, free = true)
                Option(Res.drawable.ic_sync, Res.string.sstp_online_title, onSstpList, free = true)
                if (onAether != null) {
                    Option(Res.drawable.ic_bolt, Res.string.aether_add_title, onAether, free = true)
                }
                // Rdx: Psiphon and WARP are free Rdx connection methods, not
                // generic tunnels, so they live in this group now.
                Option(Res.drawable.ic_bolt, Res.string.psiphon_add_title, onPsiphon, free = true)
                Option(Res.drawable.ic_public, Res.string.warp_add_title, onWarp, free = true)

                OptionGroup(Res.string.add_group_tunnels)
                Option(Res.drawable.ic_speed, Res.string.ssh_add_title, onSsh)
                if (LocalPlatform.current.supportsSniSpoof) Option(Res.drawable.ic_bolt, Res.string.snispoof_add_title, onSniSpoof)
                // Rdx: the DNS tunnels moved into this group; the separate
                // DNS-tunnels group was removed.
                Option(Res.drawable.ic_public, Res.string.dns_tunnel_add_title, onDnsTunnel)
                Option(Res.drawable.ic_public, Res.string.master_dns_add_title, onMasterDns)

                OptionGroup(Res.string.add_group_vpn)
                Option(Res.drawable.ic_lock, Res.string.openconnect_add_title, onOpenConnect)
                Option(Res.drawable.ic_lock, Res.string.ikev2_add_title, onIkev2)
                Option(Res.drawable.ic_lock, Res.string.sstp_option_title, onSstp)

                OptionGroup(Res.string.add_group_subscription)
                Option(Res.drawable.ic_add_link, Res.string.subs_add, onSubscription)
            }
            // A sheet owns its window, so the tour overlay must be drawn inside it:
            // composed in the app window it would land behind the sheet, and its
            // hole/caption would point at nothing.
            val tourOverlay = dev.cluvex.zedsecure.ui.onboarding.TourPins.sheetOverlay
            if (tourOverlay != null) {
                Box(Modifier.matchParentSize()) {
                    androidx.compose.runtime.DisposableEffect(Unit) {
                        dev.cluvex.zedsecure.ui.onboarding.TourPins.sheetOverlayLive = true
                        onDispose { dev.cluvex.zedsecure.ui.onboarding.TourPins.sheetOverlayLive = false }
                    }
                    tourOverlay()
                }
            }
        }
    }
}

@Composable
private fun OptionGroup(labelRes: StringResource, modifier: Modifier = Modifier) {
    Text(
        stringResource(labelRes),
        style = MaterialTheme.typography.labelLarge,
        color = MaterialTheme.colorScheme.primary,
        modifier = modifier.padding(start = 22.dp, end = 22.dp, top = 14.dp, bottom = 4.dp),
    )
}

@Composable
private fun Option(
    iconRes: DrawableResource,
    labelRes: StringResource,
    onClick: () -> Unit,
    free: Boolean = false,
    modifier: Modifier = Modifier,
) {
    Surface(onClick = onClick, color = Color.Transparent, modifier = Modifier.fillMaxWidth().then(modifier)) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 22.dp, vertical = 15.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(painterResource(iconRes), null, tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(18.dp))
            Text(stringResource(labelRes), style = MaterialTheme.typography.titleMedium, modifier = Modifier.weight(1f, fill = false))
            if (free) {
                Spacer(Modifier.width(10.dp))
                FreeBadge()
            }
        }
    }
}

@Composable
private fun FreeBadge() {
    Surface(shape = RoundedCornerShape(50), color = MaterialTheme.colorScheme.tertiary) {
        Text(
            stringResource(Res.string.add_free_badge),
            style = MaterialTheme.typography.labelSmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onTertiary,
            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
        )
    }
}

@Composable
private fun EmptyState(modifier: Modifier = Modifier) {
    Column(
        modifier = modifier.padding(horizontal = 32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        MorphingBlob(progress = 0.35f, brush = ZedGradients.idle, modifier = Modifier.size(136.dp)) {
            Icon(
                painterResource(Res.drawable.ic_dns),
                contentDescription = null,
                tint = Color.White,
                modifier = Modifier.size(50.dp),
            )
        }
        Spacer(Modifier.height(22.dp))
        Text(
            stringResource(Res.string.servers_empty_title),
            style = MaterialTheme.typography.headlineSmall,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onSurface,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            stringResource(Res.string.servers_empty_body),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
private fun RawJsonSheet(
    title: String,
    initial: String,
    onDismiss: () -> Unit,

    onSave: (String) -> String?,

    flavour: JsonFlavour = JsonFlavour.Xray,

    allowList: Boolean = false,
) {
    val platform = LocalPlatform.current
    var text by remember { mutableStateOf(initial) }

    val parsed = remember(text) {
        runCatching { JsonEditor.json.parseToJsonElement(dev.cluvex.zedsecure.domain.config.Jsonc.strip(text)) }
    }
    val lines = remember(text) { text.count { it == '\n' } + 1 }

    var saveError by remember { mutableStateOf<String?>(null) }
    androidx.compose.runtime.LaunchedEffect(text) { saveError = null }

    val usable = remember(text, flavour) {
        parsed.isSuccess && when (flavour) {
            JsonFlavour.Xray -> dev.cluvex.zedsecure.domain.config.CustomConfig.looksLikeCustomJson(text) &&
                (allowList || parsed.getOrNull() is kotlinx.serialization.json.JsonObject)
            JsonFlavour.SingBox ->
                dev.cluvex.zedsecure.domain.config.SingBoxJson.shapeOf(text) !=
                    dev.cluvex.zedsecure.domain.config.SingBoxJson.Shape.None
        }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,

        sheetState = rememberBottomSheetState(SheetValue.Hidden, setOf(SheetValue.Hidden, SheetValue.Expanded)),
    ) {
        Column(
            Modifier
                .fillMaxSize()
                .imePadding()
                .padding(start = 20.dp, end = 20.dp, bottom = 20.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)

            androidx.compose.foundation.layout.FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                AssistChip(
                    onClick = { parsed.getOrNull()?.let { text = JsonEditor.pretty.encodeToString(it) } },
                    enabled = parsed.isSuccess,
                    label = { Text(stringResource(Res.string.json_format)) },
                )
                AssistChip(
                    onClick = { parsed.getOrNull()?.let { text = JsonEditor.json.encodeToString(it) } },
                    enabled = parsed.isSuccess,
                    label = { Text(stringResource(Res.string.json_minify)) },
                )
                AssistChip(
                    onClick = { platform.copyToClipboard(text) },
                    label = { Text(stringResource(Res.string.action_copy)) },
                )
                AssistChip(
                    onClick = { platform.readClipboard()?.takeIf { it.isNotBlank() }?.let { text = it } },
                    label = { Text(stringResource(Res.string.json_paste)) },
                )
            }

            Text(
                text = saveError ?: parsed.fold(
                    onSuccess = {
                        if (usable) {
                            stringResource(Res.string.json_valid, lines)
                        } else when (flavour) {
                            JsonFlavour.Xray -> stringResource(Res.string.custom_json_invalid)
                            JsonFlavour.SingBox -> stringResource(Res.string.singbox_json_invalid)
                        }
                    },
                    onFailure = {
                        stringResource(Res.string.json_broken, it.message?.take(120).orEmpty())
                    },
                ),
                style = MaterialTheme.typography.labelSmall,
                color = if (usable && saveError == null) MaterialTheme.colorScheme.primary
                else MaterialTheme.colorScheme.error,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
            )

            OutlinedTextField(
                value = text,
                onValueChange = { text = it },
                label = { Text(stringResource(Res.string.custom_json_hint)) },
                textStyle = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                keyboardOptions = KeyboardOptions(
                    capitalization = KeyboardCapitalization.None,
                    autoCorrectEnabled = false,
                ),
                isError = text.isNotBlank() && !usable,

                modifier = Modifier.fillMaxWidth().weight(1f),
            )

            Button(
                onClick = { saveError = onSave(text.trim()) },
                enabled = usable,
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth().height(54.dp),
            ) {
                Text(stringResource(Res.string.action_save), fontWeight = FontWeight.SemiBold)
            }
        }
    }
}

private enum class JsonFlavour { Xray, SingBox }

private object JsonEditor {
    val json = kotlinx.serialization.json.Json { prettyPrint = false }
    val pretty = kotlinx.serialization.json.Json { prettyPrint = true }
}

private data class OvpnPrompt(val text: String, val name: String)

@Composable
private fun Modifier.springEntrance(index: Int, startedAt: Long, enabled: Boolean): Modifier {
    if (!enabled || System.currentTimeMillis() - startedAt > ENTRANCE_WINDOW_MS) return this
    val reveal = remember { androidx.compose.animation.core.Animatable(0f) }
    LaunchedEffect(Unit) {
        kotlinx.coroutines.delay(index.coerceAtMost(ENTRANCE_STAGGER_LIMIT) * ENTRANCE_STEP_MS)
        reveal.animateTo(1f, androidx.compose.animation.core.spring(dampingRatio = 0.62f, stiffness = 380f))
    }
    return graphicsLayer {
        val v = reveal.value
        alpha = v.coerceIn(0f, 1f)
        translationY = (1f - v) * 26.dp.toPx()
        val s = 0.96f + 0.04f * v
        scaleX = s
        scaleY = s
    }
}

private const val ENTRANCE_WINDOW_MS = 800L
private const val ENTRANCE_STAGGER_LIMIT = 12
private const val ENTRANCE_STEP_MS = 45L

private fun singBoxFormLinkOf(profile: VpnProfile): String? {
    val source = profile.source as? dev.cluvex.zedsecure.domain.config.ProfileSource.SingBox ?: return null
    source.link?.let { link -> return link.takeIf { dev.cluvex.zedsecure.domain.config.SingBoxLinks.handles(it) } }
    val root = runCatching {
        kotlinx.serialization.json.Json.parseToJsonElement(dev.cluvex.zedsecure.domain.config.Jsonc.strip(source.json))
    }.getOrNull() as? kotlinx.serialization.json.JsonObject ?: return null
    if (root.containsKey("endpoints")) return null
    val outbound = (root["outbounds"] as? kotlinx.serialization.json.JsonArray)?.singleOrNull()
        as? kotlinx.serialization.json.JsonObject ?: return null
    if (!dev.cluvex.zedsecure.domain.config.SingBoxLinks.formEditable(outbound)) return null
    val tag = (outbound["tag"] as? kotlinx.serialization.json.JsonPrimitive)?.content ?: profile.name
    return dev.cluvex.zedsecure.domain.config.SingBoxLinks.build(outbound, tag)
}

@Composable
private fun androidx.compose.foundation.layout.ColumnScope.ServerMenuItems(
    profile: VpnProfile,
    shareLink: String?,
    onShare: () -> Unit,
    onShareQr: () -> Unit,
    onEdit: () -> Unit,
    onRename: () -> Unit,
    onMoveGroup: (() -> Unit)?,
    onPingTcp: () -> Unit,
    onPingReal: () -> Unit,
    onDelete: () -> Unit,
    close: () -> Unit,
) {
    DropdownMenuItem(
        text = { Text(stringResource(Res.string.action_share)) },
        leadingIcon = { Icon(painterResource(Res.drawable.ic_ios_share), null) },

        enabled = shareLink != null,
        onClick = { close(); onShare() },
    )
    DropdownMenuItem(
        text = { Text(stringResource(Res.string.action_share_qr)) },
        leadingIcon = { Icon(painterResource(Res.drawable.ic_qr_code_2), null) },
        enabled = shareLink != null,
        onClick = { close(); onShareQr() },
    )
    DropdownMenuItem(
        text = { Text(stringResource(Res.string.action_edit)) },
        leadingIcon = { Icon(painterResource(Res.drawable.ic_edit), null) },
        enabled = profile.isEditable,
        onClick = { close(); onEdit() },
    )
    DropdownMenuItem(
        text = { Text(stringResource(Res.string.servers_rename)) },
        leadingIcon = { Icon(painterResource(Res.drawable.ic_description), null) },
        onClick = { close(); onRename() },
    )
    onMoveGroup?.let { move ->
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.groups_move)) },
            leadingIcon = { Icon(painterResource(Res.drawable.ic_add_link), null) },
            onClick = { close(); move() },
        )
    }

    if ((!profile.isManagedTunnel || profile.isSingBoxConfig) && !profile.isDnsBasedTunnel) {
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.ping_tcp)) },
            leadingIcon = { Icon(painterResource(Res.drawable.ic_speed), null) },
            onClick = { close(); onPingTcp() },
        )
        DropdownMenuItem(
            text = { Text(stringResource(Res.string.ping_real)) },
            leadingIcon = { Icon(painterResource(Res.drawable.ic_bolt), null) },
            onClick = { close(); onPingReal() },
        )
    }
    HorizontalDivider()
    DropdownMenuItem(
        text = { Text(stringResource(Res.string.action_delete)) },
        leadingIcon = { Icon(painterResource(Res.drawable.ic_delete), null) },
        onClick = { close(); onDelete() },
    )
}


/** 3.8.27 beta: "~" marks an estimated ping; a dead host shows a dash instead of -1. */
internal fun pingLabel(ping: Int, approx: Boolean): String = when {
    ping <= 0 -> "\u2014"
    approx -> "~$ping ms"
    else -> "$ping ms"
}

/** Small lime tag for the gaming WireGuard. */
@Composable
internal fun GamingTag() {
    val c = dev.cluvex.zedsecure.ui.bento.Bento.colors
    Box(
        Modifier.height(18.dp).clip(RoundedCornerShape(9.dp)).background(c.lime).padding(horizontal = 7.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            "گیمینگ",
            style = MaterialTheme.typography.labelSmall.copy(fontSize = 11.sp, fontWeight = FontWeight.SemiBold),
            color = c.onLime,
            maxLines = 1,
        )
    }
}

/** One collapsible country row of the location view. */
@Composable
internal fun LocationGroupHeader(
    group: dev.cluvex.zedsecure.data.net.PingQuality.LocationGroup,
    expanded: Boolean,
    containsActive: Boolean,
    showPing: Boolean,
    onToggle: () -> Unit,
) {
    val rotation by androidx.compose.animation.core.animateFloatAsState(if (expanded) 180f else 0f, label = "chevron")
    val title = group.code?.let { countryName(it) } ?: "سایر"
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = if (containsActive) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier.fillMaxWidth().clickable(onClick = onToggle),
    ) {
        Row(
            Modifier.fillMaxWidth().heightIn(min = 56.dp).padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (group.code != null) {
                FlagBadge(countryCode = group.code, size = 26.dp)
                Spacer(Modifier.width(12.dp))
            }
            Column(Modifier.weight(1f)) {
                Text(
                    title,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    "${group.members.size} کانفیگ",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                )
            }
            val best = group.bestPing
            if (showPing && best != null) {
                Text(
                    pingLabel(best, group.anyApproxBest),
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.Bold,
                    color = pingColor(best, MaterialTheme.colorScheme.surfaceContainer),
                    maxLines = 1,
                )
                Spacer(Modifier.width(6.dp))
            }
            Icon(
                painterResource(Res.drawable.ic_keyboard_arrow_down),
                contentDescription = if (expanded) "بستن" else "باز کردن",
                modifier = Modifier.size(24.dp).graphicsLayer { rotationZ = rotation },
            )
        }
    }
}
