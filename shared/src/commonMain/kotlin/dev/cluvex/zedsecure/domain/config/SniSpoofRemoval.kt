package dev.cluvex.zedsecure.domain.config

/**
 * 3.8.27-beta.4: the root-only SNI-spoof engine (libsnispoof) is no longer
 * shipped. Saved SNI-spoof profiles become the plain config they wrapped
 * (same id, name, subscription and history), and a pasted snispoof:// link
 * imports its underlying config; the fake SNI / clean IP are dropped.
 * A wrapped config that cannot be read is removed instead of crashing.
 */
object SniSpoofRemoval {

    /** The plain profile for the config an SNI-spoof profile wrapped, or null if unreadable. */
    fun plainProfile(
        link: String,
        id: String,
        addedAt: Long,
        name: String,
        subscriptionId: String = "",
    ): VpnProfile? = runCatching {
        val trimmed = link.trim()
        if (trimmed.isEmpty()) return null
        val plain = if (CustomConfig.looksLikeCustomJson(trimmed)) {
            VpnProfile.fromRawJson(trimmed, id, addedAt, fallbackName = name, subscriptionId = subscriptionId)
        } else {
            VpnProfile.fromAnyLink(trimmed, id, addedAt, subscriptionId = subscriptionId)
        }
        if (name.isBlank()) plain else plain.copy(name = name)
    }.getOrNull()

    /** Converts every saved SNI-spoof profile; returns null when there was nothing to change. */
    fun migrate(profiles: List<VpnProfile>): List<VpnProfile>? {
        if (profiles.none { it.source is ProfileSource.SniSpoof }) return null
        return profiles.mapNotNull { p ->
            val src = p.source as? ProfileSource.SniSpoof ?: return@mapNotNull p
            val plain = plainProfile(src.settings.link, p.id, p.addedAt, p.name, p.subscriptionId)
                ?: return@mapNotNull null
            // Keep everything the user built up on the row (pin, ping, country,
            // lock...) and swap only what describes the connection itself.
            p.copy(
                protocol = plain.protocol,
                address = plain.address,
                port = plain.port,
                transportLabel = plain.transportLabel,
                source = plain.source,
            )
        }
    }
}
