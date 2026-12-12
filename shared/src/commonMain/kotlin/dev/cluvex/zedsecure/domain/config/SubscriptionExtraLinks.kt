package dev.cluvex.zedsecure.domain.config

/**
 * Rdx 3.8.27 beta: subscription lines that used to be manual-import only.
 * `ssh://` and single-server `zedsecure://` lines (IKEv2, SSH, OpenConnect, Psiphon,
 * DNS tunnels, Tor) are now read from subscriptions too, parsed exactly like a manual
 * import, and tagged with the subscription so a refresh replaces them instead of piling up.
 * Chain payloads (which need their member links) stay manual-import only.
 */
object SubscriptionExtraLinks {
    fun handles(line: String): Boolean = SshLink.isSshLink(line) || ZedLink.isZedLink(line)

    /** A profile for [line], or null when the line is not one of these or does not parse. */
    fun toProfile(line: String, id: String, addedAt: Long, subscriptionId: String): VpnProfile? {
        val trimmed = line.trim()
        if (SshLink.isSshLink(trimmed)) {
            val (name, settings) = SshLink.parse(trimmed) ?: return null
            return VpnProfile.fromSsh(settings, id, addedAt, name).copy(subscriptionId = subscriptionId)
        }
        if (!ZedLink.isZedLink(trimmed)) return null
        val payload = ZedLink.parse(trimmed) ?: return null
        val name = payload.name
        val profile = when (val src = payload.source) {
            is ProfileSource.Psiphon -> VpnProfile.fromPsiphon(src.settings, id, addedAt, name)
            is ProfileSource.DnsTunnel -> VpnProfile.fromDnsTunnel(src.settings, id, addedAt, name)
            is ProfileSource.Tor -> VpnProfile.fromTor(id, addedAt, name)
            is ProfileSource.Ssh -> VpnProfile.fromSsh(src.settings, id, addedAt, name)
            is ProfileSource.MasterDns -> VpnProfile.fromMasterDns(src.settings, id, addedAt, name)
            is ProfileSource.OpenConnect -> VpnProfile.fromOpenConnect(src.settings, id, addedAt, name)
            is ProfileSource.Ikev2 -> VpnProfile.fromIkev2(src.settings, id, addedAt, name)
            else -> return null
        }
        return profile.copy(subscriptionId = subscriptionId)
    }

    /** Same server twice in one subscription (these sources carry no raw link to compare). */
    fun sameServer(a: VpnProfile, b: VpnProfile): Boolean =
        a.subscriptionId == b.subscriptionId && a.name == b.name && a.protocol == b.protocol &&
            a.address == b.address && a.port == b.port
}
