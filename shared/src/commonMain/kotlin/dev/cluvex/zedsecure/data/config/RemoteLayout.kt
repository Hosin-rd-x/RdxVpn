package dev.cluvex.zedsecure.data.config

import dev.cluvex.zedsecure.data.net.RdxNames
import dev.cluvex.zedsecure.domain.config.ProfileCountry
import dev.cluvex.zedsecure.domain.config.VpnProfile
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * 3.8.27-beta.2: the shape of the server list, fetched from Hossein's own
 * server (`https://shop.hosinrdx.ir/rdx-layout.json`) so it can change with no
 * app update: which configs form a collection, the collection names, their
 * order, which are open by default, separate sections (Foxy), hidden configs
 * and display names.
 *
 * The app keeps the last good copy. A failed fetch, invalid JSON or an
 * unknown file version leaves that copy (or the built-in default) in place,
 * so a broken file can never empty or scramble the list. Unknown fields are
 * ignored so the file can grow without an update.
 *
 * Group keys used by [order], [labels], [expanded] and [collapsed]:
 * a country code ("TR", "DE"), a section id ("foxy" or one from [sections]),
 * "singles" (all single configs together) and "other" (no known country).
 */
@Serializable
data class RemoteLayout(
    val version: Int = 1,
    /** A country becomes a dropdown only when its configs use at least this many different protocols. */
    val groupMinProtocols: Int = 2,
    /** Custom collections and separate sections, checked in this order; the first match wins. */
    val sections: List<Section> = emptyList(),
    /** Foxy configs always get their own section, never a country dropdown. */
    val foxySection: Boolean = true,
    val foxyTitle: String = "فاکسی",
    /** Group keys that go first, in this order. Everything else follows by quality. */
    val order: List<String> = emptyList(),
    /** Group key to the title shown on its header. */
    val labels: Map<String, String> = emptyMap(),
    /** Group keys that start open (the group with the connected config always starts open). */
    val expanded: List<String> = emptyList(),
    /** Group keys that start closed even when they hold the connected config. */
    val collapsed: List<String> = emptyList(),
    /** Regular expressions on the config name; matching configs are not shown. */
    val hide: List<String> = emptyList(),
    /** Display renames: regular expression on the config name and its replacement. */
    val rename: List<Rename> = emptyList(),
    /** Order of protocols inside a dropdown (protocol part after "⟫"); others keep quality order after them. */
    val protocolOrder: List<String> = emptyList(),
) {
    @Serializable
    data class Section(
        val id: String,
        val title: String = "",
        /** Regular expression on the config name. */
        val match: String = "",
        /** Protocols (as written after "⟫", e.g. "Reality") this section takes. */
        val protocols: List<String> = emptyList(),
        /** Country code this section takes (with [protocols] it narrows to that country). */
        val country: String? = null,
        /** true: a plain titled block that is always open; false: a dropdown like a country. */
        val flat: Boolean = false,
    )

    @Serializable
    data class Rename(val match: String, val to: String)

    companion object {
        const val SUPPORTED_VERSION = 1
        const val KEY_SINGLES = "singles"
        const val KEY_OTHER = "other"
        const val KEY_FOXY = "foxy"

        /** The built-in shape, used until the remote file has been read once. */
        val DEFAULT = RemoteLayout()

        fun parse(raw: String): RemoteLayout? {
            if (raw.isBlank() || raw.length > MAX_BYTES) return null
            val parsed = runCatching { json.decodeFromString<RemoteLayout>(raw) }.getOrNull() ?: return null
            if (parsed.version > SUPPORTED_VERSION) return null
            return parsed
        }

        private val json = Json { ignoreUnknownKeys = true; isLenient = true; coerceInputValues = true }
        private const val MAX_BYTES = 64_000
    }
}

/** One entry of the server list in the location view. */
sealed interface LayoutEntry {
    val key: String

    /** A dropdown (a country or a custom collection). [code] is its country, when it has one. */
    data class Group(
        override val key: String,
        val title: String?,
        val code: String?,
        val members: List<VpnProfile>,
        /** "2" for "Turkey 2": a second server in the same country gets its own dropdown. */
        val suffix: String? = null,
    ) : LayoutEntry {
        val bestPing: Int? get() = members.mapNotNull { it.lastPingMs?.takeIf { ms -> ms > 0 } }.minOrNull()
        val anyApproxBest: Boolean
            get() = members.filter { (it.lastPingMs ?: -1) > 0 }.minByOrNull { it.lastPingMs!! }?.pingApprox == true
    }

    /** A titled block that is always open (Foxy). */
    data class Section(override val key: String, val title: String, val members: List<VpnProfile>) : LayoutEntry

    /** A config shown on its own, with its full name and flag. */
    data class Single(override val key: String, val profile: VpnProfile) : LayoutEntry
}

object LayoutPlanner {
    private val regexCache = HashMap<String, Regex?>()

    private fun regex(pattern: String): Regex? = synchronized(regexCache) {
        regexCache.getOrPut(pattern) { runCatching { Regex(pattern, RegexOption.IGNORE_CASE) }.getOrNull() }
    }

    fun isHidden(name: String, layout: RemoteLayout): Boolean =
        layout.hide.any { p -> regex(p)?.containsMatchIn(name) == true }

    /** The name to show for a config (renames applied); the stored name never changes. */
    fun displayName(name: String, layout: RemoteLayout): String {
        var out = name
        layout.rename.forEach { r ->
            val re = regex(r.match) ?: return@forEach
            out = runCatching { re.replace(out, r.to) }.getOrDefault(out)
        }
        return out.ifBlank { name }
    }

    fun visible(profiles: List<VpnProfile>, layout: RemoteLayout): List<VpnProfile> =
        if (layout.hide.isEmpty()) profiles else profiles.filterNot { isHidden(it.name, layout) }

    private fun protocolOf(p: VpnProfile): String = RdxNames.protocolPart(p.name).lowercase().ifBlank { p.protocol.lowercase() }

    /** Country used for grouping: Foxy never counts, its country comes from Mozilla's list. */
    fun groupCountry(p: VpnProfile): String? =
        if (p.isFoxy) null
        else ProfileCountry.fromName(p.name)
            ?: p.countryCode?.trim()?.uppercase()?.takeIf { it.length == 2 }
            ?: ProfileCountry.fromFlag(p.name)

    private val RDX_LABEL = Regex("""❖\s*RDX\s*❖\s*([^⟫»|]+?)\s*(?:⟫|»|\||$)""", RegexOption.IGNORE_CASE)
    private val LABEL_NUMBER = Regex("""\s(\d+)$""")

    /** Number after the location word ("Turkey 2" gives "2"), so each server keeps its own dropdown. */
    fun serverSuffix(name: String): String? =
        RDX_LABEL.find(name)?.groupValues?.get(1)?.trim()?.let { LABEL_NUMBER.find(it)?.groupValues?.get(1) }

    private fun sectionOf(p: VpnProfile, layout: RemoteLayout): RemoteLayout.Section? = layout.sections.firstOrNull { s ->
        val byName = s.match.isBlank() || regex(s.match)?.containsMatchIn(p.name) == true
        val byProtocol = s.protocols.isEmpty() || s.protocols.any { it.equals(RdxNames.protocolPart(p.name), ignoreCase = true) }
        val byCountry = s.country.isNullOrBlank() || s.country.equals(groupCountry(p), ignoreCase = true)
        val hasRule = s.match.isNotBlank() || s.protocols.isNotEmpty() || !s.country.isNullOrBlank()
        hasRule && byName && byProtocol && byCountry
    }

    /**
     * Builds the location view from [profiles], which arrive best-first.
     * Every visible config appears exactly once.
     */
    fun plan(profiles: List<VpnProfile>, layout: RemoteLayout = RemoteLayout.DEFAULT): List<LayoutEntry> {
        data class Bucket(val key: String, val kind: Int, val title: String?, val code: String?, val members: MutableList<VpnProfile>, val suffix: String? = null)
        val buckets = LinkedHashMap<String, Bucket>()
        visible(profiles, layout).forEach { p ->
            val section = sectionOf(p, layout)
            val bucket = when {
                section != null -> buckets.getOrPut("s:" + section.id) {
                    Bucket(section.id, if (section.flat) KIND_SECTION else KIND_GROUP, section.title.ifBlank { null }, section.country?.uppercase(), mutableListOf())
                }
                p.isFoxy && layout.foxySection -> buckets.getOrPut("s:" + RemoteLayout.KEY_FOXY) {
                    Bucket(RemoteLayout.KEY_FOXY, KIND_SECTION, layout.foxyTitle, null, mutableListOf())
                }
                else -> {
                    val code = groupCountry(p)
                    val suffix = if (code != null) serverSuffix(p.name) else null
                    val key = (code ?: RemoteLayout.KEY_OTHER) + (suffix?.let { "-$it" } ?: "")
                    buckets.getOrPut("c:$key") {
                        Bucket(key, KIND_COUNTRY, null, code, mutableListOf(), suffix)
                    }
                }
            }
            bucket.members += p
        }

        val entries = ArrayList<LayoutEntry>()
        buckets.values.forEach { b ->
            val title = layout.labels[b.key] ?: b.title
            when (b.kind) {
                KIND_SECTION -> entries += LayoutEntry.Section(b.key, title ?: b.key, b.members)
                KIND_GROUP -> entries += LayoutEntry.Group(b.key, title, b.code, sortInside(b.members, layout))
                else -> {
                    val protocols = b.members.map(::protocolOf).distinct().size
                    if (b.code != null && protocols >= layout.groupMinProtocols.coerceAtLeast(1) && b.members.size >= 2) {
                        entries += LayoutEntry.Group(b.key, title, b.code, sortInside(b.members, layout), b.suffix)
                    } else {
                        b.members.forEach { entries += LayoutEntry.Single(it.id, it) }
                    }
                }
            }
        }
        return order(entries, layout)
    }

    private fun sortInside(members: List<VpnProfile>, layout: RemoteLayout): List<VpnProfile> {
        if (layout.protocolOrder.isEmpty()) return members
        val rank = layout.protocolOrder.mapIndexed { i, s -> s.lowercase() to i }.toMap()
        return members.withIndex()
            .sortedWith(compareBy<IndexedValue<VpnProfile>>({ rank[protocolOf(it.value)] ?: Int.MAX_VALUE }, { it.index }))
            .map { it.value }
    }

    /** Keys named in [RemoteLayout.order] first, in that order; the rest keep quality order; "other" last. */
    private fun order(entries: List<LayoutEntry>, layout: RemoteLayout): List<LayoutEntry> {
        val wanted = layout.order.map { it.trim().lowercase() }
        fun keyOf(e: LayoutEntry) = if (e is LayoutEntry.Single) RemoteLayout.KEY_SINGLES else e.key.lowercase()
        return entries.withIndex().sortedWith(
            compareBy<IndexedValue<LayoutEntry>>(
                { wanted.indexOf(keyOf(it.value)).let { i -> if (i < 0) Int.MAX_VALUE else i } },
                { keyOf(it.value) == RemoteLayout.KEY_OTHER },
                { it.index },
            ),
        ).map { it.value }
    }

    private const val KIND_COUNTRY = 0
    private const val KIND_GROUP = 1
    private const val KIND_SECTION = 2
}
