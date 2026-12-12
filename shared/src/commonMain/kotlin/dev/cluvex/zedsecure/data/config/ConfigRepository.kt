@file:OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)

package dev.cluvex.zedsecure.data.config

import dev.cluvex.zedsecure.platform.AppInfo
import dev.cluvex.zedsecure.platform.KeyValueStore
import dev.cluvex.zedsecure.platform.currentTimeMillis
import dev.cluvex.zedsecure.platform.HttpTextResponse
import dev.cluvex.zedsecure.platform.httpGetResponse
import dev.cluvex.zedsecure.platform.newId
import dev.cluvex.zedsecure.core.FoxyRelay
import dev.cluvex.zedsecure.crypto.ZsxCrypto
import dev.cluvex.zedsecure.crypto.ZsxExpiredException
import dev.cluvex.zedsecure.crypto.ZsxMetadata
import dev.cluvex.zedsecure.crypto.ZsxSealRequest
import dev.cluvex.zedsecure.domain.config.AetherLink
import dev.cluvex.zedsecure.domain.config.AmneziaLink
import dev.cluvex.zedsecure.domain.config.AutoMember
import dev.cluvex.zedsecure.domain.config.AutoSelectNoMembersException
import dev.cluvex.zedsecure.domain.config.AutoSelectBuild
import dev.cluvex.zedsecure.domain.config.AutoSelectIds
import dev.cluvex.zedsecure.domain.config.AutoSelectTuning
import dev.cluvex.zedsecure.domain.config.RuleGroup
import dev.cluvex.zedsecure.domain.config.SniSpoofLink
import dev.cluvex.zedsecure.domain.config.SstpLink
import dev.cluvex.zedsecure.domain.config.ZedLink
import dev.cluvex.zedsecure.domain.config.ConfigParser
import dev.cluvex.zedsecure.domain.config.AwgConfig
import dev.cluvex.zedsecure.domain.config.ShareLink
import dev.cluvex.zedsecure.domain.config.CustomConfig
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.OvpnConfig
import dev.cluvex.zedsecure.domain.config.Protocol
import dev.cluvex.zedsecure.domain.config.ServerConfig
import dev.cluvex.zedsecure.domain.config.SsdLink
import dev.cluvex.zedsecure.domain.config.SshLink
import dev.cluvex.zedsecure.domain.config.SingBoxJson
import dev.cluvex.zedsecure.domain.config.SingBoxLinks
import dev.cluvex.zedsecure.domain.config.SingBoxOnlyServers
import dev.cluvex.zedsecure.domain.config.Subscription
import dev.cluvex.zedsecure.domain.config.SubscriptionHeaders
import dev.cluvex.zedsecure.domain.config.SubscriptionMeta
import dev.cluvex.zedsecure.domain.config.SubscriptionParser
import dev.cluvex.zedsecure.domain.config.SubscriptionExtraLinks
import dev.cluvex.zedsecure.domain.config.SubscriptionSchedule
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.domain.config.XrayJsonBuilder
import kotlin.io.encoding.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject

class ProxyChainMemberMissingException(val missing: List<String>) :
    Exception("Proxy chain is missing ${missing.size} member(s): ${missing.joinToString(", ")}")

class CrossChainUnsupportedException(val reason: String, val engine: String) :
    Exception("Cross chain unsupported ($reason): $engine") {
    companion object {
        const val CARRIER = "carrier"
        const val DIALER = "dialer"
    }
}

class CrossChainUdpUnsupportedException(val protocol: String, val carrier: String) :
    Exception("$protocol needs UDP, which $carrier cannot relay")

class ConfigRepository(private val store: KeyValueStore) {
    private val json = Json { ignoreUnknownKeys = true }
    private val lenientJson = Json { ignoreUnknownKeys = true; isLenient = true }
    private val prettyJson = Json { prettyPrint = true }

    private val _profiles = MutableStateFlow(loadProfiles())
    val profiles: StateFlow<List<VpnProfile>> = _profiles.asStateFlow()

    private val _subscriptions = MutableStateFlow(loadSubscriptions())
    val subscriptions: StateFlow<List<Subscription>> = _subscriptions.asStateFlow()

    private val _activeId = MutableStateFlow(store.getString(KEY_ACTIVE))
    val activeId: StateFlow<String?> = _activeId.asStateFlow()

    /**
     * Display markers fetched from Hossein's own server (see
     * [RemoteMarkers]): small marks shown before config names that the app
     * cannot derive itself, such as the cloud for the Cloudflare list.
     * Loaded from the last-good cached copy so they show offline; refreshed
     * best-effort at startup and after subscription refreshes, never
     * failing a refresh.
     */
    private val _markers = MutableStateFlow(loadMarkers())
    val markers: StateFlow<RemoteMarkers> = _markers.asStateFlow()

    init {
        // 3.8.27 beta: per-device WireGuard keeps its key and peer cache next to the profiles.
        dev.cluvex.zedsecure.domain.config.RdxWgLink.store = store
        // Installs that predate the Foxy group still carry their Firefox
        // relays in the manual list - move them once, then never again.
        if (_profiles.value.any { it.isFoxy }) ensureFoxyGroup()
    }

    /**
     * Upgrade path for installs that seeded the SSTP subscription before the
     * main merge: rewrite the old gist URL to the own-server file, in place.
     * Creates nothing and re-seeds nothing: a user who deleted the SSTP
     * subscription keeps it deleted (no matching subscription, no-op), and
     * the seeded profiles are untouched - only the subscription's URL moves,
     * so the next refresh reads the new file.
     */
    fun migrateSstpSubscriptionUrl() {
        val old = _subscriptions.value.firstOrNull {
            it.url.equals(LEGACY_SSTP_URL, ignoreCase = true)
        } ?: return
        // If a subscription already points at the new file (e.g. the row
        // was tapped after the upgrade), rewriting the old one would leave
        // two subscriptions with the same URL. Drop the stale row instead
        // and keep its servers: the new subscription refreshes the same
        // list, so nothing is lost.
        if (_subscriptions.value.any { it.id != old.id && it.url.equals(BUNDLED_SSTP_URL, ignoreCase = true) }) {
            removeSubscription(old.id, alsoRemoveServers = false)
            return
        }
        _subscriptions.value = _subscriptions.value.map {
            if (it.id == old.id) it.copy(url = BUNDLED_SSTP_URL) else it
        }
        persistSubscriptions()
    }

    /**
     * Seeds one known-good relay when the user taps the preset button: the
     * VPN Gate mirror with the demo credentials every VPN Gate client ships
     * with. Added exactly once per install, so removing it stays removed.
     * Called only by [importPresetSubscriptions], never automatically at
     * startup and never by the constructor: tests build a repo and expect
     * it empty.
     */
    fun ensureBundledSstp() {
        migrateSstpSubscriptionUrl()
        if (store.getBoolean(KEY_SSTP_SEEDED, false)) return
        val existing = _subscriptions.value.firstOrNull { it.url == BUNDLED_SSTP_URL }
        val sub = existing ?: addSubscription(name = SSTP_GROUP, url = BUNDLED_SSTP_URL)
        // Seed the relay offline; the first refresh replaces it with whatever
        // the remote list holds, so new servers need no app update.
        runCatching { importText(BUNDLED_SSTP_LINK, subscriptionId = sub.id) }
        store.putBoolean(KEY_SSTP_SEEDED, true)
    }

    /** 3.8.27-beta.2: server-list shape from Hossein's server (see [RemoteLayout]); last good copy, never empty. */
    private val _layout = MutableStateFlow(loadLayout())
    val layout: StateFlow<RemoteLayout> = _layout.asStateFlow()

    private fun loadLayout(): RemoteLayout =
        store.getString(KEY_LAYOUT)?.let { RemoteLayout.parse(it) } ?: RemoteLayout.DEFAULT

    /**
     * Best-effort refresh of the remote list layout. A cache-busting query
     * makes sure no CDN or proxy serves a stale copy. On a failed fetch,
     * invalid JSON or an unknown version the last good layout stays.
     */
    suspend fun refreshLayout() {
        withContext(Dispatchers.IO) {
            runCatching {
                val body = fetch(
                    "$LAYOUT_URL?t=${dev.cluvex.zedsecure.platform.currentTimeMillis() / 60_000}",
                    connectTimeoutMs = 5_000,
                    readTimeoutMs = 8_000,
                ).body
                val parsed = RemoteLayout.parse(body) ?: return@runCatching
                _layout.value = parsed
                store.putString(KEY_LAYOUT, body)
            }
        }
    }

    private fun loadMarkers(): RemoteMarkers =
        store.getString(KEY_MARKERS)?.let { RemoteMarkers.parse(it) } ?: RemoteMarkers()

    /**
     * Best-effort refresh of the remote display markers. Never throws and
     * never touches profiles or subscriptions: on a failed fetch, invalid
     * JSON, or an unknown file version the last-good markers stay in place.
     * Called at startup and after successful subscription refreshes.
     */
    suspend fun refreshMarkers() {
        withContext(Dispatchers.IO) {
            runCatching {
                val body = fetch(
                    MARKERS_URL,
                    connectTimeoutMs = 5_000,
                    readTimeoutMs = 8_000,
                ).body
                val parsed = RemoteMarkers.parse(body) ?: return@runCatching
                _markers.value = parsed
                store.putString(KEY_MARKERS, body)
            }
        }
    }

    fun activeProfile(): VpnProfile? = _activeId.value?.let { profile(it) }

    fun profile(id: String): VpnProfile? =
        _profiles.value.firstOrNull { it.id == id } ?: autoSelectProfile(id)

    private fun activeExists(): Boolean = _activeId.value?.let { profile(it) } != null

    fun importText(text: String, subscriptionId: String = ""): Result<Int> = runCatching {
        val trimmed = text.trim()
        require(trimmed.isNotEmpty()) { "empty" }

        val sshLines = trimmed.lines().map { it.trim() }.filter { SshLink.isSshLink(it) }
        // 3.8.27 beta: subscriptions read ssh:// in the link loop below (tagged with the
        // subscription); this branch stays for manual pastes.
        if (sshLines.isNotEmpty() && subscriptionId.isBlank()) {
            var sshAdded = 0
            sshLines.forEach { line ->
                SshLink.parse(line)?.let { (nm, prof) -> addSsh(prof, nm); sshAdded++ }
            }
            // Mixed subscription: import the ssh links, then the remaining
            // protocols too instead of stopping at the first ssh:// line.
            val rest = trimmed.lines()
                .filter { !SshLink.isSshLink(it.trim()) }
                .joinToString("\n")
                .trim()
            if (rest.isNotEmpty()) {
                // importText already returns a Result - unwrap it directly.
                val restAdded = importText(rest, subscriptionId).getOrNull()
                if (restAdded != null && restAdded > 0) return@runCatching sshAdded + restAdded
            }
            if (sshAdded > 0) return@runCatching sshAdded
            throw IllegalArgumentException("no usable ssh:// config found")
        }

        if (ZedLink.isZedLink(trimmed) && (subscriptionId.isBlank() || ('\n' !in trimmed && '\r' !in trimmed && !isSingleServerZed(trimmed)))) {
            return@runCatching importZedLink(trimmed)
        }

        if (SniSpoofLink.isSniSpoofLink(trimmed)) {
            val (nm, prof) = SniSpoofLink.parse(trimmed)
                ?: throw IllegalArgumentException("invalid snispoof:// link")
            addSniSpoof(prof, nm)
            return@runCatching 1
        }

        // One pasted aether:// link: strict parse so a bad link fails
        // loudly instead of vanishing. Multi-line pastes fall through
        // to the link loop below, which handles aether:// lines too.
        if (AetherLink.isAetherLink(trimmed) && '\n' !in trimmed && '\r' !in trimmed) {
            val parsed = runCatching { AetherLink.parse(trimmed) }.getOrNull()
                ?: throw IllegalArgumentException("invalid aether:// link")
            if (hasAetherDuplicate(parsed.profile, subscriptionId)) {
                lastImportDuplicates = 1
                return@runCatching 0
            }
            addAether(parsed.profile, parsed.name)
            return@runCatching 1
        }

        if (SsdLink.isSsdLink(trimmed)) {
            val links = SsdLink.parse(trimmed)
            require(links.isNotEmpty()) { "no servers in this ssd:// subscription" }
            return@runCatching importText(links.joinToString("\n"), subscriptionId).getOrThrow()
        }

        if (AmneziaLink.isAmneziaLink(trimmed) || AmneziaLink.isAmneziaJson(trimmed) ||
            AmneziaLink.isAmneziaBlob(trimmed)
        ) {
            when (val payload = AmneziaLink.parse(trimmed)) {
                is AmneziaLink.Payload.Configs -> {
                    var added = 0
                    var lastError: Throwable? = null
                    payload.items.forEach { item ->

                        importText(item.text, subscriptionId)
                            .onSuccess { added += it }
                            .onFailure { lastError = it }
                    }
                    if (added == 0) {
                        throw IllegalArgumentException(
                            lastError?.message?.takeIf { it.isNotBlank() } ?: "unsupported vpn:// config",
                        )
                    }
                    return@runCatching added
                }

                AmneziaLink.Payload.Backup -> throw AmneziaLink.UnsupportedException(
                    AmneziaLink.Reason.Backup,
                    "this is an Amnezia backup - restore it, don't import it",
                )
                AmneziaLink.Payload.Subscription -> throw AmneziaLink.UnsupportedException(
                    AmneziaLink.Reason.Subscription,
                    "Amnezia Free/Premium subscriptions need Amnezia's own servers",
                )
                is AmneziaLink.Payload.Unusable -> throw AmneziaLink.UnsupportedException(
                    AmneziaLink.Reason.NoRunnableContainer,
                    "no runnable protocol in this Amnezia config (${payload.reason})",
                )
                AmneziaLink.Payload.Unsupported ->
                    throw IllegalArgumentException("unsupported vpn:// config")
            }
        }

        if (OvpnConfig.looksLikeOvpn(trimmed)) {
            addOvpn(trimmed, subscriptionId = subscriptionId).getOrThrow()
            return@runCatching 1
        }

        if (ConfigParser.looksLikeWireguardConf(trimmed)) {
            val link = ShareLink.build(ConfigParser.parseWireguardConf(trimmed))
            return@runCatching importText(link, subscriptionId).getOrThrow()
        }

        val bodies = buildList {
            runCatching { ConfigParser.decodeBase64Utf8(trimmed) }
                .getOrNull()
                ?.trim()
                ?.takeIf { it.isNotEmpty() }
                ?.let { add(it) }
            add(trimmed)
        }.distinct()

        bodies.forEach { body ->

            importSingBoxJson(body, subscriptionId)?.let { return@runCatching it }
        }

        bodies.forEach { body ->
            val custom = importCustomJson(body, subscriptionId)
            if (custom > 0) return@runCatching custom
        }

        val links = bodies.map { SubscriptionParser.extractLinks(it) }
            .firstOrNull { it.isNotEmpty() }
            ?: throw IllegalArgumentException("no supported links found")

        val current = _profiles.value
        val fresh = mutableListOf<VpnProfile>()
        var duplicates = 0
        val preset = subscriptionId.takeIf { it.isNotBlank() }
            ?.let { id -> _subscriptions.value.firstOrNull { it.id == id }?.preset }
            ?.takeUnless { it.isEmpty }
        links.map { preset?.apply(it) ?: it }.forEach { link ->
            runCatching {
                if (SubscriptionExtraLinks.handles(link)) {
                    SubscriptionExtraLinks.toProfile(link, newId(), currentTimeMillis(), subscriptionId)
                        ?: throw IllegalArgumentException("unsupported subscription line")
                } else if (SstpLink.isSstpLink(link)) {
                    val (name, settings) = SstpLink.parse(link)
                        ?: throw IllegalArgumentException("invalid sstp:// link")
                    VpnProfile(
                        id = newId(),
                        name = name,
                        protocol = "SSTP",
                        address = settings.server,
                        port = settings.port,
                        transportLabel = "SSTP",
                        source = ProfileSource.Sstp(settings),
                        addedAt = currentTimeMillis(),
                        subscriptionId = subscriptionId,
                    )
                } else if (AetherLink.isAetherLink(link)) {
                    val parsed = AetherLink.parse(link)
                    VpnProfile.fromAether(
                        settings = parsed.profile,
                        id = newId(),
                        addedAt = currentTimeMillis(),
                        name = parsed.name,
                    ).copy(subscriptionId = subscriptionId)
                } else {
                    VpnProfile.fromAnyLink(
                        link = link,
                        id = newId(),
                        addedAt = currentTimeMillis(),
                        subscriptionId = subscriptionId,
                    )
                }
            }.onSuccess { profile ->
                // Aether profiles carry no raw payload, so they dedup on
                // their session arguments instead of the link text.
                // The two cases are disjoint: Aether compares args only
                // between Aether profiles, anything else compares the
                // raw link text, so a null payload can never stand in
                // for an argument list.
                val extra = SubscriptionExtraLinks.handles(link)
                val duplicate = (current + fresh).any { existing ->
                    if (extra) return@any SubscriptionExtraLinks.sameServer(existing, profile)
                    existing.subscriptionId == subscriptionId && (
                        (profile.isAether && existing.isAether &&
                            existing.aetherSettings()?.args == profile.aetherSettings()?.args) ||
                        (!profile.isAether && existing.rawPayload() == link)
                    )
                }
                if (duplicate) duplicates++ else fresh += profile
            }
        }

        lastImportDuplicates = duplicates

        _profiles.value =
            if (subscriptionId.isBlank()) fresh + current else current + fresh
        persistProfiles()
        if (_activeId.value == null) setActive(_profiles.value.firstOrNull()?.id)
        fresh.size
    }

    private var lastImportDuplicates: Int = 0

    private fun importSingBoxJson(body: String, subscriptionId: String): Int? {
        val shape = SingBoxJson.shapeOf(body)
        if (shape == SingBoxJson.Shape.None) return null
        if (shape == SingBoxJson.Shape.FullConfig && subscriptionId.isBlank()) {
            addSingBoxConfig(body).getOrThrow()
            return 1
        }
        val servers = SingBoxJson.servers(body)
        if (servers.isEmpty()) throw IllegalArgumentException("no sing-box servers found")
        val current = _profiles.value
        val fresh = mutableListOf<VpnProfile>()
        var duplicates = 0
        servers.forEach { server ->
            val profile = VpnProfile.fromSingBox(
                server = server,
                id = newId(),
                addedAt = currentTimeMillis(),
                subscriptionId = subscriptionId,
            )
            val duplicate = (current + fresh).any {
                it.subscriptionId == subscriptionId && (it.source as? ProfileSource.SingBox)?.json == server.fragment
            }
            if (duplicate) duplicates++ else fresh += profile
        }
        lastImportDuplicates = duplicates
        _profiles.value = if (subscriptionId.isBlank()) fresh + current else current + fresh
        persistProfiles()
        if (_activeId.value == null) setActive(_profiles.value.firstOrNull()?.id)
        return fresh.size
    }

    fun addOvpn(
        text: String,
        name: String? = null,
        username: String? = null,
        password: String? = null,
        subscriptionId: String = "",
    ): Result<VpnProfile> = runCatching {
        val fragment = OvpnConfig.toSingBoxFragment(text, name = name, username = username, password = password)
        val server = SingBoxJson.servers(fragment).firstOrNull()
            ?: throw IllegalArgumentException("no OpenVPN server in the profile")
        val profile = VpnProfile.fromSingBox(
            server = server,
            id = newId(),
            addedAt = currentTimeMillis(),
            subscriptionId = subscriptionId,
            name = name,
        )
        profile.toXrayConfigJson()
        _profiles.value =
            if (subscriptionId.isBlank()) listOf(profile) + _profiles.value else _profiles.value + profile
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        profile
    }

    fun addSingBoxConfig(json: String, name: String? = null, subscriptionId: String = ""): Result<VpnProfile> = runCatching {
        require(SingBoxJson.shapeOf(json) != SingBoxJson.Shape.None) { "not a sing-box config" }
        val profile = VpnProfile.fromSingBoxConfig(
            json = json,
            id = newId(),
            addedAt = currentTimeMillis(),
            name = name,
            subscriptionId = subscriptionId,
        )
        _profiles.value = if (subscriptionId.isBlank()) listOf(profile) + _profiles.value else _profiles.value + profile
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        profile
    }

    fun updateSingBox(id: String, json: String): Result<VpnProfile> = runCatching {
        val existing = profile(id) ?: throw IllegalArgumentException("unknown profile")
        val rebuilt = when (existing.source) {
            is ProfileSource.SingBox -> {
                val server = SingBoxJson.servers(json).firstOrNull()
                    ?: throw IllegalArgumentException("no sing-box server in the JSON")
                VpnProfile.fromSingBox(server, existing.id, existing.addedAt, existing.subscriptionId, existing.name)
            }
            is ProfileSource.SingBoxConfig -> {
                require(SingBoxJson.shapeOf(json) != SingBoxJson.Shape.None) { "not a sing-box config" }
                VpnProfile.fromSingBoxConfig(json, existing.id, existing.addedAt, existing.name, existing.subscriptionId)
            }
            else -> throw IllegalArgumentException("not a sing-box profile")
        }.copy(lastPingMs = existing.lastPingMs, countryCode = existing.countryCode)
        _profiles.value = _profiles.value.map { if (it.id == id) rebuilt else it }
        persistProfiles()
        rebuilt
    }

    private fun importCustomJson(body: String, subscriptionId: String): Int {
        if (!CustomConfig.looksLikeCustomJson(body)) return 0

        val clean = dev.cluvex.zedsecure.domain.config.Jsonc.strip(body)
        val element = runCatching { lenientJson.parseToJsonElement(clean) }.getOrNull() ?: return 0

        val objects: List<JsonObject> = when (element) {
            is JsonArray -> element.mapNotNull { it as? JsonObject }
            is JsonObject -> listOf(element)
            else -> emptyList()
        }
        if (objects.isEmpty()) return 0

        var added = 0
        objects.forEach { obj ->
            val raw = prettyJson.encodeToString(JsonObject.serializer(), obj)
            runCatching { addRawJson(raw, subscriptionId = subscriptionId).getOrThrow() }
                .onSuccess { added++ }
        }
        return added
    }

    fun addRawJson(
        rawJson: String,
        name: String? = null,
        subscriptionId: String = "",
    ): Result<VpnProfile> = runCatching {
        val profile = VpnProfile.fromRawJson(
            rawJson = rawJson,
            id = newId(),
            addedAt = currentTimeMillis(),
            fallbackName = name,
            subscriptionId = subscriptionId,
        )

        profile.toXrayConfigJson()

        _profiles.value =
            if (subscriptionId.isBlank()) listOf(profile) + _profiles.value
            else _profiles.value + profile
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        profile
    }

    fun updateRawJson(id: String, rawJson: String): Result<VpnProfile> = runCatching {
        val existing = profile(id) ?: throw IllegalArgumentException("unknown profile")
        val rebuilt = VpnProfile.fromRawJson(
            rawJson = rawJson,
            id = existing.id,
            addedAt = existing.addedAt,
            fallbackName = existing.name,
            subscriptionId = existing.subscriptionId,
        ).copy(lastPingMs = existing.lastPingMs, countryCode = existing.countryCode)
        rebuilt.toXrayConfigJson()
        _profiles.value = _profiles.value.map { if (it.id == id) rebuilt else it }
        persistProfiles()
        rebuilt
    }

    private fun carryOver(existing: VpnProfile?, built: VpnProfile): VpnProfile =
        if (existing == null) built else built.copy(
            subscriptionId = existing.subscriptionId,
            lastPingMs = existing.lastPingMs,
            countryCode = existing.countryCode,
            bytesDown = existing.bytesDown,
            bytesUp = existing.bytesUp,
        )

    fun addPsiphon(
        settings: dev.cluvex.zedsecure.domain.config.PsiphonProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromPsiphon(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addDnsTunnel(
        settings: dev.cluvex.zedsecure.domain.config.DnsTunnelProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromDnsTunnel(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addMasterDns(
        settings: dev.cluvex.zedsecure.domain.config.MasterDnsProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromMasterDns(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addOpenConnect(
        settings: dev.cluvex.zedsecure.domain.config.OpenConnectProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromOpenConnect(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun rememberOpenConnectCert(id: String, pin: String): Boolean {
        val target = profile(id) ?: return false
        val settings = target.openConnectSettings() ?: return false
        if (pin.isBlank() || settings.serverCertSha256 == pin) return false
        addOpenConnect(settings.copy(serverCertSha256 = pin), target.name, target.id)
        return true
    }

    /** Manual SSTP entry: host/port plus the PAP/MS-CHAPv2 credentials. */
    fun addSstp(
        settings: dev.cluvex.zedsecure.domain.config.SstpProfile,
        name: String,
        id: String? = null,
        subscriptionId: String? = null,
        activate: Boolean = true,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile(
            id = existing?.id ?: newId(),
            name = name.ifBlank { settings.server },
            protocol = "SSTP",
            address = settings.server,
            port = settings.port,
            transportLabel = "SSTP",
            subscriptionId = subscriptionId ?: existing?.subscriptionId ?: "",
            source = ProfileSource.Sstp(settings),
            addedAt = currentTimeMillis(),
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (activate && _activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addIkev2(
        settings: dev.cluvex.zedsecure.domain.config.Ikev2Profile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromIkev2(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addAether(
        settings: dev.cluvex.zedsecure.domain.config.AetherProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromAether(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    /** True when an Aether profile with the same session arguments already exists. */
    private fun hasAetherDuplicate(
        profile: dev.cluvex.zedsecure.domain.config.AetherProfile,
        subscriptionId: String,
    ): Boolean = _profiles.value.any {
        it.subscriptionId == subscriptionId && it.aetherSettings()?.args == profile.args
    }

    fun addProxyChain(memberIds: List<String>, name: String, id: String? = null): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromProxyChain(
            memberIds = memberIds,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { built ->

            if (existing == null) built else built.copy(
                lastPingMs = existing.lastPingMs,
                countryCode = existing.countryCode,
                bytesDown = existing.bytesDown,
                bytesUp = existing.bytesUp,
                subscriptionId = existing.subscriptionId,
            )
        }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addCrossChain(
        innerId: String,
        outerId: String,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromCrossChain(
            innerId = innerId,
            outerId = outerId,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
            innerName = profile(innerId)?.name.orEmpty(),
            outerName = profile(outerId)?.name.orEmpty(),
        ).let { built ->
            if (existing == null) built else built.copy(
                lastPingMs = existing.lastPingMs,
                countryCode = existing.countryCode,
                bytesDown = existing.bytesDown,
                bytesUp = existing.bytesUp,
                subscriptionId = existing.subscriptionId,
            )
        }
        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun crossChainMembers(profile: VpnProfile): Pair<VpnProfile, VpnProfile> {
        val (innerId, outerId) = profile.crossChainSettings()
            ?: throw IllegalStateException("not a cross-chain profile")
        val missing = mutableListOf<String>()
        val inner = profile(innerId) ?: run { missing += innerId.take(8); null }
        val outer = profile(outerId) ?: run { missing += outerId.take(8); null }
        if (missing.isNotEmpty()) throw ProxyChainMemberMissingException(missing)
        inner!!; outer!!
        if (!outer.canCarryChain) {
            throw CrossChainUnsupportedException(CrossChainUnsupportedException.CARRIER, outer.name)
        }
        if (!inner.canDialThroughProxy) {
            throw CrossChainUnsupportedException(CrossChainUnsupportedException.DIALER, inner.name)
        }
        udpMismatch(inner, outer)?.let { throw it }
        return inner to outer
    }

    fun udpMismatch(inner: VpnProfile, outer: VpnProfile): CrossChainUdpUnsupportedException? {
        if (outer.carrierRelaysUdp) return null
        val offending = udpProtocolsOf(inner) ?: return null
        return CrossChainUdpUnsupportedException(offending, outer.name)
    }

    private val SEALED_UNKNOWN = "locked config"

    private fun udpProtocolsOf(profile: VpnProfile): String? {
        fun offending(c: ServerConfig): String? {
            val udpProtocol = c.protocol.isUdpBased
            val udpTransport = c.transport.network.lowercase() in setOf("kcp", "mkcp")
            return when {
                udpProtocol -> c.protocol.label
                udpTransport -> c.transport.network.uppercase()
                else -> null
            }
        }
        profile.proxyChainSettings()?.let { ids ->
            return ids.asSequence()
                .mapNotNull { profile(it)?.rawPayload() }
                .mapNotNull { runCatching { ConfigParser.parse(it) }.getOrNull() }
                .mapNotNull { offending(it) }
                .firstOrNull()
        }

        if (profile.source is ProfileSource.Sealed) return SEALED_UNKNOWN

        (profile.source as? ProfileSource.SingBox)?.let { src ->
            val server = SingBoxJson.servers(src.json).firstOrNull() ?: return null
            return server.label.takeIf { server.udp }
        }
        val payload = profile.rawPayload() ?: return null
        runCatching { ConfigParser.parse(payload) }.getOrNull()?.let { return offending(it) }

        val lower = payload.lowercase()
        return when {
            "\"protocol\": \"wireguard\"" in lower || "\"protocol\":\"wireguard\"" in lower -> "WireGuard"
            "\"protocol\": \"hysteria\"" in lower || "\"protocol\":\"hysteria\"" in lower -> "Hysteria2"
            "\"network\": \"kcp\"" in lower || "\"network\":\"kcp\"" in lower -> "mKCP"
            else -> null
        }
    }

    fun buildChainConfig(
        profile: VpnProfile,
        options: XrayJsonBuilder.BuildOptions,
        forSpeedtest: Boolean = false,
    ): String {
        val ids = profile.proxyChainSettings()
            ?: throw IllegalStateException("not a proxy-chain profile")
        val missing = mutableListOf<String>()
        val servers = ids.mapNotNull { memberId ->
            val member = profile(memberId)
            if (member == null) {
                missing += memberId.take(8)
                return@mapNotNull null
            }

            (member.source as? ProfileSource.SingBox)?.let { src ->
                val server = SingBoxJson.servers(src.json).firstOrNull()
                    ?: run { missing += member.name; return@mapNotNull null }
                return@mapNotNull XrayJsonBuilder.ChainHop.SingBox(src.json, src.carrier, server)
            }
            (member.source as? ProfileSource.RawJson)?.takeIf { member.isServerless }?.let { src ->
                return@mapNotNull XrayJsonBuilder.ChainHop.Serverless(src.json)
            }
            val payload = member.rawPayload()
            if (payload == null) {
                missing += member.name
                return@mapNotNull null
            }
            if (SingBoxLinks.handles(payload)) {
                val parsed = runCatching { SingBoxLinks.parse(payload) }.getOrNull()
                val server = parsed?.let { SingBoxJson.servers(it.fragment).firstOrNull() }
                    ?: run { missing += member.name; return@mapNotNull null }
                return@mapNotNull XrayJsonBuilder.ChainHop.SingBox(parsed.fragment, parsed.name, server)
            }
            runCatching { ConfigParser.parse(payload) }.getOrNull()?.let { XrayJsonBuilder.ChainHop.Xray(it) }
                ?: run { missing += member.name; null }
        }
        if (missing.isNotEmpty()) throw ProxyChainMemberMissingException(missing)
        require(servers.isNotEmpty()) { "proxy chain has no usable members" }
        return XrayJsonBuilder.buildChainHops(servers, options = options, forSpeedtest = forSpeedtest)
    }

    fun chainProbeConfig(profile: VpnProfile): String? {
        if (!profile.isProxyChain) return null
        return runCatching {
            buildChainConfig(profile, XrayJsonBuilder.BuildOptions(), forSpeedtest = true)
        }.getOrNull()
    }

    fun resolveRuleOutbounds(
        rulesets: List<dev.cluvex.zedsecure.domain.model.RulesetItem>,
    ): Map<String, ServerConfig> = rulesets
        .asSequence()
        .filter { it.enabled }
        .mapNotNull { rule ->
            val id = dev.cluvex.zedsecure.domain.model.RulesetItem.profileIdOf(rule.outboundTag)
                ?: return@mapNotNull null
            profile(id)?.linkServer?.let { rule.outboundTag to it }
        }
        .toMap()

    fun plainWireguardAmong(ids: Collection<String>): List<String> =
        _profiles.value.filter { p ->
            p.id in ids && p.protocol == Protocol.WIREGUARD.name &&
                runCatching { ConfigParser.parse(p.rawPayload().orEmpty()).awg.isEmpty }
                    .getOrDefault(false)
        }.map { it.id }

    fun enableWireguardObfuscation(ids: Collection<String>): Int {
        var changed = 0
        _profiles.value = _profiles.value.map { p ->
            if (p.id !in ids) return@map p
            val link = p.rawPayload() ?: return@map p
            val parsed = runCatching { ConfigParser.parse(link) }.getOrNull() ?: return@map p
            if (parsed.protocol != Protocol.WIREGUARD || !parsed.awg.isEmpty) return@map p
            val obfuscated = parsed.copy(
                protocol = Protocol.AMNEZIAWG,
                awg = AwgConfig.amneziaDefaults(),
                runOnSingBox = false,
            )
            changed++
            p.copy(
                protocol = Protocol.AMNEZIAWG.name,
                transportLabel = obfuscated.transportLabel,
                source = ProfileSource.Link(ShareLink.build(obfuscated)),
            )
        }
        if (changed > 0) persistProfiles()
        return changed
    }

    fun shareLinkOf(profile: VpnProfile): String? {
        val src = profile.source
        val memberIds = when (src) {
            is ProfileSource.ProxyChain -> src.memberIds
            is ProfileSource.CrossChain -> listOf(src.innerId, src.outerId)
            else -> return profile.rawPayload()
        }
        val byId = _profiles.value.associateBy { it.id }
        val members = memberIds.map { id ->
            val member = byId[id] ?: return null

            shareLinkOf(member) ?: return null
        }
        return ZedLink.build(profile.name, src, members)
    }

    private fun isSingleServerZed(text: String): Boolean =
        SubscriptionExtraLinks.toProfile(text, "probe", 0L, "x") != null

    private fun importZedLink(text: String): Int {
        val payload = ZedLink.parse(text)
            ?: throw IllegalArgumentException("invalid zedsecure:// link")
        val name = payload.name
        return when (val src = payload.source) {
            is ProfileSource.Psiphon -> { addPsiphon(src.settings, name); 1 }
            is ProfileSource.DnsTunnel -> { addDnsTunnel(src.settings, name); 1 }
            is ProfileSource.Tor -> { addTor(name); 1 }
            is ProfileSource.Ssh -> { addSsh(src.settings, name); 1 }
            is ProfileSource.MasterDns -> { addMasterDns(src.settings, name); 1 }
            is ProfileSource.OpenConnect -> { addOpenConnect(src.settings, name); 1 }
            is ProfileSource.Ikev2 -> { addIkev2(src.settings, name); 1 }
            is ProfileSource.ProxyChain, is ProfileSource.CrossChain -> {
                val ids = payload.members.map { link ->
                    val before = _profiles.value.map { it.id }.toSet()
                    importText(link).getOrThrow()
                    _profiles.value.firstOrNull { it.id !in before }?.id
                        ?: throw IllegalArgumentException("chain member did not import")
                }
                if (src is ProfileSource.ProxyChain) addProxyChain(ids, name)
                else {
                    if (ids.size < 2) throw IllegalArgumentException("cross-chain link needs two members")
                    addCrossChain(ids[0], ids[1], name)
                }
                1
            }
            else -> throw IllegalArgumentException("unsupported zedsecure:// payload")
        }
    }

    fun autoSelectProfile(id: String): VpnProfile? {
        if (!AutoSelectIds.isAuto(id)) return null
        val subscriptionId = AutoSelectIds.subscriptionOf(id)
        val groupName = when (subscriptionId) {
            null, "" -> ""
            else -> _subscriptions.value.firstOrNull { it.id == subscriptionId }?.name ?: return null
        }
        return VpnProfile.fromAutoSelect(subscriptionId, groupName, autoSelectMembers(subscriptionId).size)
    }

    fun autoSelectMembers(subscriptionId: String?, excluded: Set<String> = emptySet()): List<VpnProfile> = _profiles.value.filter { p ->
        !p.isLocked &&
            (subscriptionId == null || p.subscriptionId == subscriptionId) &&
            (p.source is ProfileSource.Link || p.source is ProfileSource.RawJson || p.source is ProfileSource.SingBox) &&
            (excluded.isEmpty() || dev.cluvex.zedsecure.domain.config.ProfileCountry.of(p) !in excluded)
    }

    /**
     * The pool an auto-select card offers in this scope. Xray-capable members first (their engine
     * switches between them live); when a scope holds fewer than two of those, fall back to the
     * Firefox relays so auto-select also works on Firefox-only scopes. Always homogeneous, so the
     * caller can tell which engine a card belongs to.
     */
    fun autoSelectPool(subscriptionId: String?): List<VpnProfile> {
        val foxy = _profiles.value.filter { p ->
            !p.isLocked &&
                (subscriptionId == null || p.subscriptionId == subscriptionId) &&
                p.source is ProfileSource.Foxy
        }
        if (foxy.size >= 2) return foxy
        val xray = autoSelectMembers(subscriptionId)
        if (xray.size >= 2) return xray
        return emptyList()
    }

    /** Lowest measured ping in the pool; the first member when nothing has been pinged yet. */
    fun fastestMember(pool: List<VpnProfile>): VpnProfile? =
        pool.filter { (it.lastPingMs ?: -1) > 0 }.minByOrNull { it.lastPingMs ?: Int.MAX_VALUE }
            ?: pool.firstOrNull()

    /**
     * Where a Firefox (Foxy) tunnel should land: the picked relay, or the fastest member of the
     * active auto pool. Null for Xray/IKEv2 profiles - those never start the Foxy service.
     */
    fun foxyConnectProfile(profile: VpnProfile?): VpnProfile? {
        if (profile == null) return null
        if (profile.isFoxy) return profile
        if (!profile.isAutoSelect) return null
        val pool = autoSelectPool(profile.autoSelectSettings()?.subscriptionId)
        if (pool.isEmpty() || pool.any { !it.isFoxy }) return null
        return fastestMember(pool)
    }

    private fun autoMembersOf(members: List<VpnProfile>): List<AutoMember> = members.mapNotNull { p ->
        when (val src = p.source) {
            is ProfileSource.Link -> if (SingBoxLinks.handles(src.link)) {
                runCatching { SingBoxLinks.parse(src.link) }.getOrNull()
                    ?.let { AutoMember.SingBox(p.id, it.fragment, it.name) }
            } else {
                runCatching { ConfigParser.parse(src.link) }.getOrNull()
                    ?.let { AutoMember.Server(p.id, it) }
            }
            is ProfileSource.RawJson -> AutoMember.Custom(p.id, src.json)
            is ProfileSource.SingBox -> AutoMember.SingBox(p.id, src.json, src.carrier)
            else -> null
        }
    }

    private fun fastestOf(members: List<VpnProfile>): String? =
        members.filter { (it.lastPingMs ?: -1) > 0 }.minByOrNull { it.lastPingMs!! }?.id

    fun resolveRuleGroups(
        rulesets: List<dev.cluvex.zedsecure.domain.model.RulesetItem>,
        excluded: Set<String> = emptySet(),
    ): Map<String, RuleGroup> = rulesets
        .asSequence()
        .filter { it.enabled && AutoSelectIds.isAuto(it.outboundTag) }
        .map { it.outboundTag }
        .distinct()
        .mapNotNull { tag ->
            val subscriptionId = AutoSelectIds.subscriptionOf(tag)
            if (!subscriptionId.isNullOrEmpty() && _subscriptions.value.none { it.id == subscriptionId }) return@mapNotNull null
            val members = autoSelectMembers(subscriptionId, excluded)
            val built = autoMembersOf(members)
            if (built.isEmpty()) return@mapNotNull null
            tag to RuleGroup(built, fastestOf(members))
        }
        .toMap()

    fun buildAutoSelectConfig(
        profile: VpnProfile,
        options: XrayJsonBuilder.BuildOptions,
        tuning: AutoSelectTuning,
    ): AutoSelectBuild {
        val group = profile.autoSelectSettings() ?: throw IllegalStateException("not an auto-select profile")
        val members = autoSelectMembers(group.subscriptionId, tuning.excludedCountries)
        if (members.isEmpty() && tuning.excludedCountries.isNotEmpty()) {
            val all = autoSelectMembers(group.subscriptionId).size
            if (all > 0) throw AutoSelectNoMembersException(skipped = 0, excluded = all)
        }
        val built = autoMembersOf(members)
        val remembered = lastAutoSelectPick(profile.id)?.takeIf { id -> members.any { it.id == id } }
        val fastest = fastestOf(members)
        return XrayJsonBuilder.buildAutoSelect(
            members = built,
            tuning = tuning.copy(initialProfileId = tuning.initialProfileId ?: remembered ?: fastest),
            options = options,
        )
    }

    fun rememberAutoSelectPick(autoId: String, memberProfileId: String) {
        if (lastAutoSelectPick(autoId) != memberProfileId) store.putString(KEY_AUTO_PICK + autoId, memberProfileId)
    }

    fun lastAutoSelectPick(autoId: String): String? = store.getString(KEY_AUTO_PICK + autoId)

    fun addSniSpoof(
        settings: dev.cluvex.zedsecure.domain.config.SniSpoofProfile,
        name: String,
        id: String? = null,
    ): VpnProfile {
        val existing = id?.let { profile(it) }
        val profile = VpnProfile.fromSniSpoof(
            settings = settings,
            id = existing?.id ?: newId(),
            addedAt = existing?.addedAt ?: currentTimeMillis(),
            name = name,
        ).let { carryOver(existing, it) }

        _profiles.value = if (existing != null) {
            _profiles.value.map { if (it.id == profile.id) profile else it }
        } else {
            listOf(profile) + _profiles.value
        }
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addSsh(settings: dev.cluvex.zedsecure.domain.config.SshProfile, name: String): VpnProfile {
        val profile = VpnProfile.fromSsh(
            settings = settings,
            id = newId(),
            addedAt = currentTimeMillis(),
            name = name,
        )
        _profiles.value = listOf(profile) + _profiles.value
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    fun addTor(name: String): VpnProfile {
        val profile = VpnProfile.fromTor(
            id = newId(),
            addedAt = currentTimeMillis(),
            name = name,
        )
        _profiles.value = listOf(profile) + _profiles.value
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        return profile
    }

    /**
     * Inserts Mozilla relays fetched for the Firefox tunnel as regular server
     * entries (source [ProfileSource.Foxy]) so they show up in the list and take
     * part in pings like any other server. Relays already present are skipped, so
     * repeated imports only add what is new. Returns how many were added.
     */
    fun addFoxy(relays: List<FoxyRelay>): Int {
        if (relays.isEmpty()) return 0
        val current = _profiles.value
        val known = current.mapNotNull { (it.source as? ProfileSource.Foxy)?.hostname }.toSet()
        val fresh = relays.filter { it.hostname.isNotBlank() && it.hostname !in known }
        if (fresh.isEmpty()) return 0
        val foxyGroupId = ensureFoxyGroup().id
        val built = fresh.map { relay ->
            VpnProfile(
                id = newId(),
                name = relay.cityName.ifBlank { relay.hostname },
                protocol = "Firefox",
                address = relay.host,
                port = relay.port,
                subscriptionId = foxyGroupId,
                transportLabel = relay.countryName.ifBlank { "Firefox" },
                source = ProfileSource.Foxy(
                    hostname = relay.hostname,
                    countryCode = relay.countryCode.ifBlank { null },
                ),
                addedAt = currentTimeMillis(),
                countryCode = relay.countryCode.ifBlank { null },
            ).let { p -> p.copy(countryCode = dev.cluvex.zedsecure.domain.config.ProfileCountry.fixed(p)) }
        }
        _profiles.value = built + current
        persistProfiles()
        if (_activeId.value == null) setActive(built.first().id)
        return built.size
    }

    fun update(profile: VpnProfile) {
        _profiles.update { list -> list.map { if (it.id == profile.id) profile else it } }
        persistProfiles()
    }

    fun reorder(shownIdsInNewOrder: List<String>) {
        val current = _profiles.value
        val shownSet = shownIdsInNewOrder.toSet()
        val byId = current.associateBy { it.id }
        val newShown = shownIdsInNewOrder.mapNotNull { byId[it] }.iterator()
        _profiles.value = current.map { if (it.id in shownSet && newShown.hasNext()) newShown.next() else it }
        persistProfiles()
    }

    fun rename(id: String, newName: String) {
        profile(id)?.let { update(it.copy(name = newName)) }
    }

    fun remove(id: String) {
        _profiles.value = _profiles.value.filterNot { it.id == id }

        scrubChainMember(id)
        if (_activeId.value == id) setActive(_profiles.value.firstOrNull()?.id)
        persistProfiles()
    }

    private fun scrubChainMember(memberId: String) {
        val affected = _profiles.value.filter {
            it.proxyChainSettings()?.contains(memberId) == true
        }
        if (affected.isEmpty()) return
        val doomed = mutableSetOf<String>()
        _profiles.update { list ->
            list.mapNotNull { p ->
                val ids = p.proxyChainSettings() ?: return@mapNotNull p
                if (memberId !in ids) return@mapNotNull p
                val kept = ids.filterNot { it == memberId }
                if (kept.size < 2) {
                    doomed += p.id
                    null
                } else {
                    VpnProfile.fromProxyChain(
                        memberIds = kept,
                        id = p.id,
                        addedAt = p.addedAt,
                        name = p.name,
                    ).copy(
                        lastPingMs = p.lastPingMs,
                        countryCode = p.countryCode,
                        bytesDown = p.bytesDown,
                        bytesUp = p.bytesUp,
                        subscriptionId = p.subscriptionId,
                    )
                }
            }
        }
        if (_activeId.value in doomed) setActive(_profiles.value.firstOrNull()?.id)
    }

    fun removeAll(predicate: (VpnProfile) -> Boolean) {
        _profiles.value = _profiles.value.filterNot(predicate)
        if (!activeExists()) {
            setActive(_profiles.value.firstOrNull()?.id)
        }
        persistProfiles()
    }

    fun removeDuplicates(): Int {
        val seen = HashSet<String>()
        val kept = ArrayList<VpnProfile>()
        var removed = 0
        _profiles.value.forEach { profile ->
            val key = profile.rawPayload() ?: profile.id
            if (profile.isLocked || seen.add(key)) kept += profile else removed++
        }
        if (removed > 0) {
            _profiles.value = kept
            if (!activeExists()) setActive(kept.firstOrNull()?.id)
            persistProfiles()
        }
        return removed
    }

    fun removeInvalid(): Int {
        val before = _profiles.value.size
        _profiles.value = _profiles.value.filter { keepAsValid(it) }
        val removed = before - _profiles.value.size
        if (removed > 0) {
            if (!activeExists()) {
                setActive(_profiles.value.firstOrNull()?.id)
            }
            persistProfiles()
        }
        return removed
    }

    fun invalidCount(): Int = _profiles.value.count { !keepAsValid(it) }

    private fun keepAsValid(profile: VpnProfile): Boolean {
        if (profile.isLocked || profile.isManagedTunnel || profile.isProxyChain || profile.isFoxy || profile.isAether) return true
        if (profile.isRdxWg) return true

        if (!profile.isCustom && !profile.isSingBoxConfig &&
            (profile.address.isBlank() || profile.address == "-" || profile.port <= 0)
        ) {
            return false
        }

        profile.lastPingMs?.let { if (it < 0) return false }
        return runCatching { profile.toXrayConfigJson() }.isSuccess
    }

    /** 3.8.27 beta: sorts by quality history (ping now, smoothed ping, answer and
     *  connect success). Configs that gave no ping go to the end; none is removed. */
    fun sortByTestResults() {
        _profiles.value = dev.cluvex.zedsecure.data.net.PingQuality.sorted(_profiles.value)
        persistProfiles()
    }

    /** 3.8.27 beta: server list grouped by country (collapsible rows). On by default. */
    var locationView: Boolean
        get() = store.getBoolean("location_view", true)
        set(value) = store.putBoolean("location_view", value)

    /** 3.8.27 beta: remembers whether a connection through [id] worked, for ordering. */
    fun recordConnection(id: String, ok: Boolean) {
        _profiles.update { list ->
            list.map { if (it.id == id) dev.cluvex.zedsecure.data.net.PingQuality.withConnection(it, ok) else it }
        }
        persistProfiles()
    }

    fun exportAllPayloads(): String =
        _profiles.value.mapNotNull { it.rawPayload() }.joinToString("\n")

    /** Payloads of exactly [ids], in list order — the selection-aware export. */
    fun exportPayloads(ids: Collection<String>): String {
        val wanted = ids.toSet()
        return _profiles.value
            .filter { it.id in wanted }
            .mapNotNull { it.rawPayload() }
            .joinToString("\n")
    }

    fun setActive(id: String?) {
        _activeId.value = id
        store.putString(KEY_ACTIVE, id)
    }

    fun addUsage(id: String, downDelta: Long, upDelta: Long, persist: Boolean) {
        if (downDelta <= 0 && upDelta <= 0 && !persist) return
        _profiles.update { list ->
            list.map {
                if (it.id == id) it.copy(bytesDown = it.bytesDown + downDelta, bytesUp = it.bytesUp + upDelta)
                else it
            }
        }
        if (persist) persistProfiles()
    }

    fun resetUsage(id: String) {
        profile(id)?.let { update(it.copy(bytesDown = 0, bytesUp = 0)) }
    }

    fun setPing(
        id: String,
        pingMs: Int?,
        countryCode: String? = null,
        persist: Boolean = true,
        approx: Boolean = dev.cluvex.zedsecure.data.net.PingService.isApprox(id),
    ) {
        val now = dev.cluvex.zedsecure.platform.currentTimeMillis()
        _profiles.update { list ->
            list.map {
                // A second call with the same ping only adds the country: don't count it twice.
                val countryOnly = countryCode != null && pingMs != null && pingMs == it.lastPingMs
                val base = if (countryOnly) it
                    else dev.cluvex.zedsecure.data.net.PingQuality.withPing(it, pingMs, approx, now)
                if (it.id == id) base.copy(
                    // 3.8.26: the country in our RDX config names always wins.
                    // 3.8.27-beta.3: so does Mozilla's country for Foxy relays
                    // (their Fastly hosts always geo-locate to the US).
                    countryCode = dev.cluvex.zedsecure.domain.config.ProfileCountry.fixed(it)
                        ?: countryCode ?: it.countryCode,
                )
                else it
            }
        }
        if (persist) persistProfiles()
    }

    fun flushProfiles() = persistProfiles()

    /** 3.8.26 one-time fix: flags learned on older builds came from api.ip.sb,
     *  which mislabels some datacenters, and Cloudflare-fronted configs always
     *  learned "US". Forget every learned country (RDX names get theirs from the
     *  name; Psiphon keeps the country the user picked) so they are learned again. */
    fun resetLearnedCountries() {
        _profiles.update { list ->
            list.map { p ->
                when {
                    p.isPsiphon -> p
                    else -> {
                        val named = dev.cluvex.zedsecure.domain.config.ProfileCountry.fixed(p)
                        if (p.countryCode != named) p.copy(countryCode = named) else p
                    }
                }
            }
        }
        persistProfiles()
    }

    /** 3.8.27-beta.3 one-time fix: Foxy relays learned "US" from the Fastly
     *  anycast address (3.8.26 wiped their real country, then the geo lookup
     *  put them all in America). Give every Foxy relay its own country back. */
    fun repairFoxyCountries() {
        _profiles.update { list ->
            list.map { p ->
                if (!dev.cluvex.zedsecure.domain.config.ProfileCountry.isFoxyLike(p)) p
                else {
                    val code = dev.cluvex.zedsecure.domain.config.ProfileCountry.fixed(p)
                    if (p.countryCode != code) p.copy(countryCode = code) else p
                }
            }
        }
        persistProfiles()
    }

    fun clearPings(ids: Collection<String>, persist: Boolean = true) {
        if (ids.isEmpty()) return
        val target = ids.toSet()
        _profiles.update { list ->
            list.map { if (it.id in target && it.lastPingMs != null) it.copy(lastPingMs = null, pingApprox = false) else it }
        }
        if (persist) persistProfiles()
    }

    suspend fun importPasted(
        text: String,
        subscriptionId: String = "",
        autoName: String? = null,
    ): Result<PastedImport> {
        subscriptionUrlIn(text)?.let { return importSubscriptionUrl(it, name = autoName) }
        val parsed = runCatching {
            lastImportDuplicates = 0
            val added = importText(text, subscriptionId).getOrThrow()
            PastedImport(count = added, subscription = false, duplicates = lastImportDuplicates)
        }
        if (parsed.getOrNull()?.let { it.count > 0 || it.duplicates > 0 } == true) return parsed
        val url = soleUrlIn(text) ?: return parsed
        return importSubscriptionUrl(url, name = autoName, keepIfUnreachable = false)
    }

    /**
     * One-tap import of [PresetSubscriptions.URLS]. Re-running refreshes the
     * entries instead of duplicating them, so the button stays safe to tap.
     * Returns how many servers now sit behind those subscriptions.
     *
     * This is also the only place the bundled SSTP relay is seeded
     * ([ensureBundledSstp]): nothing is added automatically at startup any
     * more — SSTP servers appear only when the user taps this button.
     */
    suspend fun importPresetSubscriptions(names: List<String>): Result<Int> = runCatching {
        ensureBundledSstp()
        var total = 0
        var failures = 0
        PresetSubscriptions.URLS.forEachIndexed { index, url ->
            val name = names.getOrNull(index) ?: url.substringAfterLast('/')
            // importSubscriptionUrl already returns a Result — wrap once, not twice.
            importSubscriptionUrl(url, name)
                .onSuccess { total += it.count }
                .onFailure { failures++ }
        }
        if (failures > 0 && total == 0) throw IllegalArgumentException("preset subscriptions unreachable")
        dropLegacyPresets()
        total
    }

    /**
     * One-tap import of [PresetSubscriptions.SERVER_URLS] (the "RDX - SERVER"
     * button). Same refresh-not-duplicate semantics as
     * [importPresetSubscriptions], but deliberately WITHOUT the bundled SSTP
     * seeding and WITHOUT the legacy-preset cleanup: those belong to the
     * Cloudflare preset button only.
     */
    suspend fun importServerSubscriptions(names: List<String>): Result<Int> = runCatching {
        var total = 0
        var failures = 0
        PresetSubscriptions.SERVER_URLS.forEachIndexed { index, url ->
            val name = names.getOrNull(index) ?: url.substringAfterLast('/')
            importSubscriptionUrl(url, name)
                .onSuccess { total += it.count }
                .onFailure { failures++ }
        }
        if (failures > 0 && total == 0) throw IllegalArgumentException("server subscription unreachable")
        total
    }

    /**
     * Preset subscriptions merged away server-side: their configs now
     * arrive through PresetSubscriptions.URLS, so both the entry and its
     * servers go away. Runs only after a successful refresh of the merged
     * sub, so nothing is lost while the network is down.
     */
    private fun dropLegacyPresets() {
        val legacy = PresetSubscriptions.LEGACY_URLS.map { it.lowercase() }.toSet()
        val keep = PresetSubscriptions.URLS.map { it.lowercase() }.toSet()
        _subscriptions.value
            .filter { it.url.lowercase() in legacy && it.url.lowercase() !in keep }
            .forEach { removeSubscription(it.id, alsoRemoveServers = true) }
    }

    suspend fun importSubscriptionUrl(
        url: String,
        name: String?,
        keepIfUnreachable: Boolean = true,
    ): Result<PastedImport> = runCatching {
        val existing = _subscriptions.value.firstOrNull { it.url.equals(url, ignoreCase = true) }
        val sub = existing ?: addSubscription(name = name?.trim().orEmpty(), url = url)
        val added = updateSubscription(sub.id).getOrElse { e ->
            val savedForLater = existing == null && keepIfUnreachable && e is SubscriptionUnreachableException
            if (existing == null && !savedForLater) removeSubscription(sub.id)
            throw SubscriptionNotFetchedException(
                name = _subscriptions.value.firstOrNull { it.id == sub.id }?.name ?: sub.name,
                savedForLater = savedForLater,
                cause = e,
            )
        }

        val finalName = _subscriptions.value.firstOrNull { it.id == sub.id }?.name ?: sub.name
        PastedImport(count = added, subscription = true, subscriptionName = finalName)
    }

    class SubscriptionUnreachableException(cause: Throwable) : Exception(cause.message, cause)

    class SubscriptionNotFetchedException(
        val name: String,
        val savedForLater: Boolean,
        cause: Throwable,
    ) : Exception(cause.message, cause)

    data class PastedImport(
        val count: Int,
        val subscription: Boolean,
        val subscriptionName: String = "",

        val duplicates: Int = 0,
    )

    fun addSubscription(name: String, url: String, userAgent: String? = null): Subscription {
        val sub = Subscription(
            id = newId(),
            name = name.ifBlank { url.take(40) },
            url = url.trim(),
            userAgent = userAgent?.trim()?.takeIf { it.isNotBlank() },
        )
        _subscriptions.value = _subscriptions.value + sub
        persistSubscriptions()
        return sub
    }

    /** Reuses an existing empty-URL group of [name], creating it when missing. */
    fun ensureGroup(name: String): Subscription {
        val trimmed = name.trim()
        return _subscriptions.value.firstOrNull {
            it.url.isBlank() && it.name.equals(trimmed, ignoreCase = true)
        } ?: addGroup(trimmed)
    }

    /**
     * Firefox relays get their own group so they stay out of the manual list
     * and a Mozilla server-list refresh can never look like a user edit.
     */
    fun ensureFoxyGroup(): Subscription {
        val group = ensureGroup(FOXY_GROUP)
        val strays = _profiles.value.filter { it.isFoxy && it.subscriptionId != group.id }
        if (strays.isNotEmpty()) {
            val strayIds = strays.map { it.id }.toSet()
            _profiles.value = _profiles.value.map {
                if (it.id in strayIds) it.copy(subscriptionId = group.id) else it
            }
            persistProfiles()
        }
        return group
    }

    fun addGroup(name: String): Subscription {
        val group = Subscription(id = newId(), name = name.trim().ifBlank { "Group" }, url = "")
        _subscriptions.value = _subscriptions.value + group
        persistSubscriptions()
        return group
    }

    fun moveToGroup(profileId: String, groupId: String) = moveToGroup(listOf(profileId), groupId)

    fun moveToGroup(profileIds: Collection<String>, groupId: String) {
        val ids = profileIds.toSet()
        if (ids.isEmpty()) return
        _profiles.value = _profiles.value.map {
            if (it.id in ids) it.copy(subscriptionId = groupId) else it
        }
        persistProfiles()
    }

    fun removeAll(ids: Collection<String>) {
        val doomed = ids.toSet()
        if (doomed.isEmpty()) return
        _profiles.value = _profiles.value.filterNot { it.id in doomed }
        doomed.forEach { scrubChainMember(it) }
        if (_activeId.value in doomed) setActive(_profiles.value.firstOrNull()?.id)
        persistProfiles()
    }

    fun renameSubscription(id: String, newName: String) {
        val trimmed = newName.trim()
        if (trimmed.isEmpty()) return
        _subscriptions.value = _subscriptions.value.map {
            if (it.id == id) it.copy(name = trimmed) else it
        }
        persistSubscriptions()
    }

    fun editSubscription(
        id: String,
        newName: String,
        userAgent: String?,
        newUrl: String? = null,
        preset: dev.cluvex.zedsecure.domain.config.SubscriptionPreset? = null,
    ) {
        val trimmedName = newName.trim()
        val trimmedUa = userAgent?.trim()?.takeIf { it.isNotBlank() }
        val trimmedUrl = newUrl?.trim()?.takeIf { it.isNotBlank() }
        _subscriptions.value = _subscriptions.value.map {
            if (it.id != id) it
            else it.copy(
                name = trimmedName.ifEmpty { it.name },
                url = trimmedUrl ?: it.url,
                userAgent = trimmedUa,
                preset = preset ?: it.preset,
            )
        }
        persistSubscriptions()
    }

    fun looksLikeSubscriptionUrl(text: String): Boolean = subscriptionUrlIn(text) != null

    private fun subscriptionUrlIn(text: String): String? {
        val t = text.withoutFormatChars().trim()
        if (t.isEmpty() || t.any { it.isWhitespace() }) return null
        return t.takeIf { it.startsWith("http://", true) || it.startsWith("https://", true) }
    }

    private fun soleUrlIn(text: String): String? =
        URL_IN_TEXT.findAll(text.withoutFormatChars())
            .map { it.value.trimEnd(*URL_TRAILING_PUNCTUATION) }
            .filter { it.length > "https://".length }
            .distinct()
            .singleOrNull()

    private fun String.withoutFormatChars(): String = filterNot { it.category == CharCategory.FORMAT }

    private fun reuseIdentities(subscriptionId: String, previous: List<VpnProfile>) {
        if (previous.isEmpty()) return
        val taken = mutableSetOf<String>()
        fun keys(p: VpnProfile) = listOf(
            p.rawPayload()?.let { "link:$it" },
            "ep:${p.name}|${p.address}|${p.port}",
            "name:${p.name}",
        )

        val byKey = HashMap<String, VpnProfile>()
        for (tier in 0..2) {
            previous.forEach { old ->
                val k = keys(old).getOrNull(tier) ?: return@forEach
                byKey.putIfAbsent(k, old)
            }
        }
        _profiles.update { list ->
            list.map { p ->
                if (p.subscriptionId != subscriptionId) return@map p
                val old = keys(p).asSequence()
                    .filterNotNull()
                    .mapNotNull { byKey[it] }
                    .firstOrNull { it.id !in taken }
                    ?: return@map p
                taken += old.id
                p.copy(
                    id = old.id,
                    addedAt = old.addedAt,
                    lastPingMs = p.lastPingMs ?: old.lastPingMs,
                    countryCode = p.countryCode ?: old.countryCode,
                    bytesDown = old.bytesDown,
                    bytesUp = old.bytesUp,
                    pingApprox = old.pingApprox,
                    avgPingMs = old.avgPingMs,
                    okCount = old.okCount,
                    failCount = old.failCount,
                    connectOk = old.connectOk,
                    connectFail = old.connectFail,
                    lastOkAt = old.lastOkAt,
                )
            }
        }
        persistProfiles()
    }

    fun removeSubscription(id: String, alsoRemoveServers: Boolean = true) {
        _subscriptions.value = _subscriptions.value.filterNot { it.id == id }
        persistSubscriptions()
        if (alsoRemoveServers) removeAll { it.subscriptionId == id }
    }

    fun moveSubscription(fromId: String, toId: String) {
        val list = _subscriptions.value.toMutableList()
        val from = list.indexOfFirst { it.id == fromId }
        val to = list.indexOfFirst { it.id == toId }
        if (from < 0 || to < 0 || from == to) return
        list.add(to, list.removeAt(from))
        _subscriptions.value = list
        persistSubscriptions()
    }

    fun setSubscriptionEnabled(id: String, enabled: Boolean) {
        _subscriptions.value = _subscriptions.value.map {
            if (it.id == id) it.copy(enabled = enabled) else it
        }
        persistSubscriptions()
    }

    suspend fun updateSubscription(id: String): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            val sub = _subscriptions.value.firstOrNull { it.id == id }
                ?: throw IllegalArgumentException("unknown subscription")

            if (sub.url.isBlank()) return@runCatching 0
            val primaryUa = resolveUa(sub.userAgent)
            val response = runCatching { fetch(sub.url, primaryUa) }
                .getOrElse { throw SubscriptionUnreachableException(it) }
            val body = response.body
            var meta = SubscriptionHeaders.parse(response.headers)

            val previous = _profiles.value.filter { it.subscriptionId == id }

            val previousActive = _activeId.value

            removeAll { it.subscriptionId == id }
            val first = importText(body, subscriptionId = id)
            var added = first.getOrElse { 0 }
            if (added == 0) {
                val fallbackUas = listOf(
                    if (primaryUa.startsWith(V2RAYNG_UA_PREFIX)) ALT_UA else DEFAULT_UA,
                    SING_BOX_UA,
                ).filter { it != primaryUa }
                val seenBodies = mutableSetOf(body)
                for (fallbackUa in fallbackUas) {
                    val retry = runCatching { fetch(sub.url, fallbackUa) }.getOrNull() ?: continue
                    if (!seenBodies.add(retry.body)) continue
                    added = importText(retry.body, subscriptionId = id).getOrElse { 0 }
                    if (added > 0) {
                        if (!SubscriptionHeaders.parse(retry.headers).isEmpty) {
                            meta = SubscriptionHeaders.parse(retry.headers)
                        }
                        break
                    }
                }
            }

            if (added == 0) {
                // A refresh that fetches nothing must never eat the
                // servers the user already had: a 404 page, an empty
                // file, or a host that went away leaves the old list
                // untouched, and the error still surfaces to the user.
                if (previous.isNotEmpty()) {
                    _profiles.value = previous + _profiles.value
                    persistProfiles()
                    if (previousActive != null && previous.any { it.id == previousActive }) {
                        setActive(previousActive)
                    }
                }
                throw first.exceptionOrNull()
                    ?: IllegalArgumentException("no supported configs found")
            }

            previous.firstOrNull { it.id == previousActive && SingBoxOnlyServers.isPlaceholder(it) }?.let { old ->
                _profiles.value
                    .firstOrNull { it.subscriptionId == id && it.name == old.name && SingBoxOnlyServers.isPlaceholder(it) }
                    ?.let { setActive(it.id) }
            }

            added += replaceSingBoxPlaceholders(id, sub.url)
            reuseIdentities(id, previous)
            if (previousActive != null && _activeId.value != previousActive &&
                profile(previousActive) != null
            ) {
                setActive(previousActive)
            }
            _subscriptions.value = _subscriptions.value.map {
                if (it.id == id) {
                    it.withMeta(meta).copy(lastUpdated = currentTimeMillis(), serverCount = added)
                } else {
                    it
                }
            }
            persistSubscriptions()
            // Best-effort: markers never fail or block a subscription refresh.
            runCatching { refreshMarkers() }
            runCatching { refreshLayout() }
            added
        }
    }

    private fun replaceSingBoxPlaceholders(subscriptionId: String, url: String): Int {
        val imported = _profiles.value.filter { it.subscriptionId == subscriptionId }
        val placeholders = imported.filter { SingBoxOnlyServers.isPlaceholder(it) }
        if (placeholders.isEmpty()) return 0
        val body = runCatching { fetch(url, SING_BOX_UA).body }.getOrNull() ?: return 0
        if (SingBoxJson.shapeOf(body) == SingBoxJson.Shape.None) return 0
        val missing = SingBoxOnlyServers.missing(imported, SingBoxJson.servers(body))
        if (missing.isEmpty()) return 0
        val now = currentTimeMillis()
        val fresh = missing.map {
            VpnProfile.fromSingBox(server = it, id = newId(), addedAt = now, subscriptionId = subscriptionId)
        }
        val activeIndex = placeholders.indexOfFirst { it.id == _activeId.value }
        _profiles.value = SingBoxOnlyServers.splice(_profiles.value, placeholders, fresh)
        persistProfiles()
        if (activeIndex >= 0) {
            setActive(fresh.getOrNull(activeIndex)?.takeIf { fresh.size == placeholders.size }?.id ?: fresh.first().id)
        }
        return fresh.size - placeholders.size
    }

    private fun Subscription.withMeta(meta: SubscriptionMeta): Subscription {
        val unnamed = name.isBlank() || name == url.take(40)
        return copy(
            name = if (unnamed && meta.title != null) meta.title else name,
            upload = meta.upload,
            download = meta.download,
            total = meta.total,
            expireAt = meta.expireAt,
            title = meta.title,
            updateIntervalHours = meta.updateIntervalHours,
            supportUrl = meta.supportUrl,
            webPageUrl = meta.webPageUrl,
        )
    }

    fun dueSubscriptions(globalIntervalHours: Int, nowMs: Long = currentTimeMillis()): List<Subscription> =
        _subscriptions.value.filter { SubscriptionSchedule.isDue(it, globalIntervalHours, nowMs) }

    suspend fun updateDueSubscriptions(globalIntervalHours: Int): Int {
        var ok = 0
        dueSubscriptions(globalIntervalHours).forEach { sub ->
            if (updateSubscription(sub.id).isSuccess) ok++
        }
        return ok
    }

    suspend fun updateAllSubscriptions(): Int {
        var total = 0
        _subscriptions.value.filter { it.enabled }.forEach { sub ->
            updateSubscription(sub.id).onSuccess { total += it }
        }
        return total
    }

    private fun fetch(
        url: String,
        userAgent: String? = null,
        connectTimeoutMs: Int = 15_000,
        readTimeoutMs: Int = 20_000,
    ): HttpTextResponse {
        val ua = resolveUa(userAgent)
        val tunnelPort = dev.cluvex.zedsecure.core.VpnManager.activeSocksPort?.takeIf {
            it > 0 && dev.cluvex.zedsecure.core.VpnManager.status.value.state ==
                dev.cluvex.zedsecure.domain.model.ConnectionState.Connected
        }
        if (tunnelPort != null) {
            runCatching {
                return httpGetResponse(
                    url,
                    userAgent = ua,
                    socksPort = tunnelPort,
                    connectTimeoutMs = connectTimeoutMs,
                    readTimeoutMs = readTimeoutMs,
                )
            }
        }
        return httpGetResponse(
            url,
            userAgent = ua,
            connectTimeoutMs = connectTimeoutMs,
            readTimeoutMs = readTimeoutMs,
        )
    }

    private fun resolveUa(userAgent: String?): String =
        userAgent?.trim()?.takeIf { it.isNotBlank() } ?: DEFAULT_UA

    fun createLockedZsx(request: ZsxSealRequest): ByteArray = ZsxCrypto.seal(request)

    fun peekLocked(bytes: ByteArray): ZsxMetadata = ZsxCrypto.peek(bytes)

    fun importLocked(bytes: ByteArray, password: String?): Result<VpnProfile> = runCatching {
        val meta = ZsxCrypto.peek(bytes)
        if (meta.isExpired) throw ZsxExpiredException()
        val payload = ZsxCrypto.open(bytes, password)
        val resealed = ZsxCrypto.seal(
            ZsxSealRequest(
                configPayload = payload,
                nameEn = meta.nameEn,
                nameFa = meta.nameFa,
                note = meta.note,
                expiresAt = meta.expiresAt,
                password = null,
            ),
        )
        val name = meta.nameEn.ifBlank { meta.nameFa }.ifBlank { "Locked config" }
        val profile = VpnProfile(
            id = newId(),
            name = name,
            protocol = "LOCKED",
            address = "•••",
            port = 0,
            transportLabel = "Locked · .zsx",
            source = ProfileSource.Sealed(Base64.encode(resealed)),
            addedAt = currentTimeMillis(),
            isLocked = true,
            note = meta.note.takeIf { it.isNotBlank() },
        )
        profile.toXrayConfigJson()
        _profiles.value = _profiles.value + profile
        persistProfiles()
        if (_activeId.value == null) setActive(profile.id)
        profile
    }

    private fun persistProfiles() {
        store.putString(KEY_PROFILES, json.encodeToString(_profiles.value))
    }

    private fun persistSubscriptions() {
        store.putString(KEY_SUBS, json.encodeToString(_subscriptions.value))
    }

    private fun loadProfiles(): List<VpnProfile> {
        val raw = store.getString(KEY_PROFILES) ?: return emptyList()
        val loaded = runCatching { json.decodeFromString<List<VpnProfile>>(raw) }.getOrDefault(emptyList())
        return repairOpenVpnType(loaded)
    }

    private fun repairOpenVpnType(profiles: List<VpnProfile>): List<VpnProfile> {
        var changed = false
        val repaired = profiles.map { profile ->
            val json = when (val source = profile.source) {
                is ProfileSource.SingBox -> source.json
                is ProfileSource.SingBoxConfig -> source.json
                else -> return@map profile
            }
            if (!json.contains("\"openvpn\"")) return@map profile
            val fixed = SingBoxJson.retypeOpenVpn(json) ?: return@map profile
            changed = true
            when (profile.source) {
                is ProfileSource.SingBox -> profile.copy(source = ProfileSource.SingBox(fixed))
                else -> profile.copy(source = ProfileSource.SingBoxConfig(fixed))
            }
        }
        if (changed) {
            store.putString(KEY_PROFILES, json.encodeToString(repaired))
        }
        return repaired
    }

    private fun loadSubscriptions(): List<Subscription> {
        val raw = store.getString(KEY_SUBS) ?: return emptyList()
        return runCatching { json.decodeFromString<List<Subscription>>(raw) }.getOrDefault(emptyList())
    }

    companion object {
        const val FOXY_GROUP = "Foxy . RDX"
        const val SSTP_GROUP = "SSTP . RDX"

        /**
         * Remote list behind the SSTP tab - servers are added there, not in a
         * release. Hosted on Hossein's own server since the main merge
         * (previously the ba90aa95 gist; that gist URL is the rollback
         * pointer if the server file ever goes away).
         */
        const val BUNDLED_SSTP_URL =
            "https://shop.hosinrdx.ir/sstp.txt"

        /** Pre-merge SSTP list location; only used to migrate old installs. */
        private const val LEGACY_SSTP_URL =
            "https://gist.githubusercontent.com/Hosin-rd-x/ba90aa95ae8d4e2d95d59c759ec5a2a1/raw/sstp.txt"
        private const val BUNDLED_SSTP_LINK = "sstp://Vpn:vpn@public-vpn-156.opengw.net:443"
        private const val KEY_SSTP_SEEDED = "seeded_sstp"
        private const val PREFS = "zed_configs"
        private const val KEY_PROFILES = "profiles"
        private const val KEY_SUBS = "subscriptions"
        private const val KEY_ACTIVE = "active_id"
        private const val KEY_MARKERS = "remote_markers"
        private const val KEY_LAYOUT = "remote_layout"

        /** Server-list layout (see [RemoteLayout]); edited on Hossein's server, never in a release. */
        private const val LAYOUT_URL = "https://shop.hosinrdx.ir/rdx-layout.json"

        /** Remote display markers (see [RemoteMarkers]); edited on Hossein's server, never in a release. */
        private const val MARKERS_URL = "https://shop.hosinrdx.ir/rdx-markers.json"
        private const val KEY_AUTO_PICK = "auto_pick:"

        val DEFAULT_UA = "v2rayNG/${AppInfo.versionName}"

        val ALT_UA = "RdxVpn/${AppInfo.versionName}"

        const val SING_BOX_UA = "SFA/1.14.0"

        const val V2RAYNG_UA_PREFIX = "v2rayNG/"

        private val URL_IN_TEXT = Regex("""https?://[^\s<>"'«»]+""", RegexOption.IGNORE_CASE)

        private val URL_TRAILING_PUNCTUATION = charArrayOf('.', ',', ';', ':', '!', '?', ')', ']', '}', '،', '؛')
    }
}
