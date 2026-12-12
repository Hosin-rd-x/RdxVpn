package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.data.net.FoxyRelays
import dev.cluvex.zedsecure.data.net.PingQuality
import dev.cluvex.zedsecure.data.net.RdxNames
import dev.cluvex.zedsecure.data.net.RdxWgRegistrar
import dev.cluvex.zedsecure.data.update.UpdateChecker
import dev.cluvex.zedsecure.domain.config.ConfigParser
import dev.cluvex.zedsecure.domain.config.Ikev2Profile
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.RdxWgException
import dev.cluvex.zedsecure.domain.config.RdxWgLink
import dev.cluvex.zedsecure.domain.config.SubscriptionExtraLinks
import dev.cluvex.zedsecure.domain.config.SubscriptionParser
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.domain.config.ZedLink
import dev.cluvex.zedsecure.platform.KeyValueStore
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/** 3.8.27 beta logic: quality ordering, location groups, Foxy relays, versions, rdxwg, sub lines. */
class BetaLogicTest {

    private fun p(id: String, name: String, ping: Int? = null) = VpnProfile(
        id = id, name = name, protocol = "VLESS", address = "1.2.3.4", port = 443,
        transportLabel = "TCP", source = ProfileSource.Link("vless://x@1.2.3.4:443"), addedAt = 0L,
        lastPingMs = ping,
    )

    // ---- quality / ordering ----

    @Test
    fun failedPingIsDemotedNotDropped() {
        val good = PingQuality.withPing(p("a", "A"), 120, false, 1)
        val dead = PingQuality.withPing(p("b", "B"), -1, false, 1)
        val unknown = p("c", "C")
        val sorted = PingQuality.sorted(listOf(dead, unknown, good))
        assertEquals(listOf("a", "c", "b"), sorted.map { it.id })
        assertEquals(3, sorted.size)
        assertEquals(1, dead.failCount)
        assertEquals(1, good.okCount)
    }

    @Test
    fun historyBeatsOneLuckyPing() {
        var steady = p("s", "S")
        repeat(5) { steady = PingQuality.withPing(steady, 150, false, 1) }
        steady = PingQuality.withConnection(steady, true)
        var flaky = p("f", "F")
        repeat(4) { flaky = PingQuality.withPing(flaky, -1, false, 1) }
        flaky = PingQuality.withPing(flaky, 110, false, 1)
        flaky = PingQuality.withConnection(flaky, false)
        assertEquals("s", PingQuality.probeOrder(listOf(flaky, steady)).first().id)
    }

    @Test
    fun movingAverageFollowsNewPings() {
        var x = PingQuality.withPing(p("a", "A"), 100, false, 1)
        x = PingQuality.withPing(x, 200, false, 2)
        assertEquals(140, x.avgPingMs)
        assertEquals(2L, x.lastOkAt)
        val cleared = PingQuality.withPing(x, null, false, 3)
        assertNull(cleared.lastPingMs)
        assertEquals(140, cleared.avgPingMs)
    }

    // ---- location groups and names ----

    @Test
    fun groupsByCountryWithOtherLast() {
        val list = listOf(
            p("1", "❖ RDX ❖ Germany ⟫ Reality", 90),
            p("2", "my own server"),
            p("3", "❖ RDX ❖ Turkey ⟫ Trojan", 60),
            p("4", "❖ RDX ❖ Turkey 2 ⟫ VMess", 70),
            p("5", "❖ RDX ❖ Germany ⟫ VLESS", 95),
        )
        val groups = PingQuality.groupByLocation(list)
        assertEquals(listOf("TR", "DE", null), groups.map { it.code })
        assertEquals(listOf("3", "4"), groups[0].members.map { it.id })
        assertEquals(60, groups[0].bestPing)
        assertEquals(PingQuality.OTHER_KEY, groups[2].key)
    }

    @Test
    fun shortNamesShowOnlyTheProtocol() {
        assertEquals("Reality", RdxNames.protocolPart("❖ RDX ❖ Germany ⟫ Reality"))
        assertEquals("Gaming", RdxNames.protocolPart("❖ RDX ❖ Turkey ⟫ Gaming"))
        assertEquals("WG", RdxNames.protocolPart("❖ RDX ❖ USA ⟫ WG"))
        assertEquals("plain name", RdxNames.protocolPart("plain name"))
        assertTrue(RdxNames.isGaming("❖ RDX ❖ Turkey ⟫ Gaming"))
        assertFalse(RdxNames.isGaming("❖ RDX ❖ Turkey ⟫ WG"))
    }

    // ---- Foxy relays ----

    @Test
    fun relayRankingPicksFastestAndKeepsFallbacks() {
        val (trk, ger, usa, swe) = FoxyRelays.ALL
        val ranked = FoxyRelays.rank(listOf(trk to 300L, ger to 80L, usa to -1L, swe to 120L))
        assertEquals(listOf(ger, swe, trk, usa), ranked.map { it.first })
        val raced = runBlocking {
            FoxyRelays.race { r -> if (r == usa) -1L else if (r == trk) 50L else 200L }
        }
        assertEquals(trk, raced.first().first)
        assertFalse(raced.any { it.first == usa })
    }

    @Test
    fun relayListHasNoFilteredServer() {
        assertFalse(FoxyRelays.ALL.any { it.address == "13.63.54.155" })
        assertEquals(4, FoxyRelays.ALL.size)
    }

    // ---- versions ----

    @Test
    fun betaIsBelowItsStableAndAboveOlderStable() {
        assertTrue(UpdateChecker.compareVersions("3.8.27-beta.1", "3.8.27") < 0)
        assertTrue(UpdateChecker.compareVersions("3.8.27-beta.1", "3.8.26") > 0)
        assertTrue(UpdateChecker.compareVersions("3.8.26", "3.8.27-beta.1") < 0)
        assertTrue(UpdateChecker.compareVersions("3.8.27-beta.2", "3.8.27-beta.1") > 0)
        assertEquals(0, UpdateChecker.compareVersions("v3.8.26", "3.8.26"))
        assertTrue(UpdateChecker.compareVersions("3.8.28", "3.8.27-beta.3") > 0)
    }

    // ---- rdxwg ----

    private class MemStore : KeyValueStore {
        val m = HashMap<String, Any?>()
        override fun getString(key: String) = m[key] as String?
        override fun putString(key: String, value: String?) { m[key] = value }
        override fun getInt(key: String, default: Int) = (m[key] as Int?) ?: default
        override fun putInt(key: String, value: Int) { m[key] = value }
        override fun getBoolean(key: String, default: Boolean) = (m[key] as Boolean?) ?: default
        override fun putBoolean(key: String, value: Boolean) { m[key] = value }
        override fun remove(key: String) { m.remove(key) }
    }

    private val line = "rdxwg://trk.hosinrdx.ir:8445?ep=45.136.5.147:2408#%E2%9D%96%20RDX%20%E2%9D%96%20Turkey%202%20%E2%9F%AB%20WG"

    @Test
    fun parsesRdxwgLine() {
        val x = RdxWgLink.parse(line)
        assertEquals("trk.hosinrdx.ir", x.regHost)
        assertEquals(8445, x.regPort)
        assertEquals("45.136.5.147", x.epHost)
        assertEquals(2408, x.epPort)
        assertEquals("❖ RDX ❖ Turkey 2 ⟫ WG", x.name)
        assertEquals("https://trk.hosinrdx.ir:8445/wg/register", x.registerUrl)
        assertTrue(ConfigParser.isSupportedLink(line))
        val noEp = RdxWgLink.parse("rdxwg://usa.hosinrdx.ir:8445#x")
        assertEquals("usa.hosinrdx.ir", noEp.epHost)
        assertNull(RdxWgLink.parseOrNull("rdxwg://nohostport"))
    }

    @Test
    fun rdxwgBecomesAWireguardProfile() {
        val prof = VpnProfile.fromAnyLink(line, "id1", 0L, subscriptionId = "s")
        assertTrue(prof.isRdxWg)
        assertEquals("WIREGUARD", prof.protocol)
        assertEquals("trk.hosinrdx.ir", prof.address)
        assertEquals(8445, prof.port)
        assertEquals("❖ RDX ❖ Turkey 2 ⟫ WG", prof.name)
    }

    @Test
    fun keyPairIsValidX25519() {
        // RFC 7748 section 6.1 test vector (Alice).
        val priv = java.util.Base64.getEncoder().encodeToString(
            hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
        )
        val pub = java.util.Base64.getEncoder().encodeToString(
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
        )
        assertEquals(pub, RdxWgRegistrar.publicKeyOf(priv))
        val (a, b) = RdxWgRegistrar.generateKeyPair()
        assertEquals(b, RdxWgRegistrar.publicKeyOf(a))
    }

    @Test
    fun registersOnceThenUsesCache() = runBlocking {
        val store = MemStore()
        RdxWgLink.store = store
        var calls = 0
        var sentBody = ""
        val post: suspend (String, Map<String, String>, String) -> Pair<Int, String> = { url, headers, body ->
            calls++
            sentBody = body
            assertEquals("https://trk.hosinrdx.ir:8445/wg/register", url)
            assertTrue(headers.containsKey("X-RDX-Token"))
            200 to """{"address":"10.66.0.7/32","server_pubkey":"hBnWQOnyZ8rPe2QmLyd0ofgk6Tqx0ds4g1lQAxbbG3Q=","endpoint":"trk.hosinrdx.ir:2408","dns":"1.1.1.1","mtu":1280,"keepalive":25,"allowed_ips":"0.0.0.0/0, ::/0"}"""
        }
        val wg1 = RdxWgRegistrar.ensure(line, post = post)
        val wg2 = RdxWgRegistrar.ensure(line, post = post)
        assertEquals(1, calls)
        assertEquals(wg1, wg2)
        assertTrue(sentBody.contains("\"pubkey\"") && sentBody.contains("\"device_id\""))
        val cfg = ConfigParser.parse(wg1)
        assertEquals("45.136.5.147", cfg.address)
        assertEquals(2408, cfg.port)
        assertEquals(1280, cfg.wireguardMtu)
        assertEquals(listOf("10.66.0.7/32"), cfg.localAddresses)
        assertNotNull(store.getString("rdxwg_device_id"))
        // Same device id and key on the next registration.
        val id = store.getString("rdxwg_device_id")
        RdxWgRegistrar.ensure(line, forceRefresh = true, post = post)
        assertEquals(id, store.getString("rdxwg_device_id"))
        assertEquals(2, calls)
    }

    @Test
    fun registerFailuresGivePersianErrors() = runBlocking {
        RdxWgLink.store = MemStore()
        try {
            RdxWgRegistrar.ensure(line, post = { _, _, _ -> 403 to "no" })
            fail("expected an error")
        } catch (e: RdxWgException) {
            assertEquals(RdxWgException.Kind.Rejected, e.kind)
            assertTrue(e.persianMessage.contains("وایرگارد"))
        }
        try {
            RdxWgRegistrar.ensure(line, post = { _, _, _ -> throw java.io.IOException("timeout") })
            fail("expected an error")
        } catch (e: RdxWgException) {
            assertEquals(RdxWgException.Kind.Unreachable, e.kind)
        }
        try {
            RdxWgRegistrar.ensure(line, post = { _, _, _ -> 200 to "{}" })
            fail("expected an error")
        } catch (e: RdxWgException) {
            assertEquals(RdxWgException.Kind.BadResponse, e.kind)
        }
    }

    @Test
    fun unregisteredRdxwgDoesNotBuildButReportsWhy() {
        RdxWgLink.store = MemStore()
        val prof = VpnProfile.fromAnyLink(line, "id1", 0L)
        try {
            prof.toXrayConfigJson()
            fail("expected NotRegistered")
        } catch (e: RdxWgException) {
            assertEquals(RdxWgException.Kind.NotRegistered, e.kind)
        }
    }

    // ---- subscription reader ----

    @Test
    fun unknownSchemeLinesAreSkippedSilently() {
        // The 3.8.26 reader path: lines with a scheme it does not know are dropped, the rest kept.
        val body = "vless://u@1.2.3.4:443?security=none#a\nrdxfuture://x:1?ep=y#b\ntrojan://p@5.6.7.8:443#c"
        val links = SubscriptionParser.extractLinks(body)
        assertEquals(2, links.size)
        assertFalse(links.any { it.startsWith("rdxfuture") })
    }

    @Test
    fun subscriptionReadsSshAndZedsecureLines() {
        val ikev2 = ProfileSource.Ikev2(Ikev2Profile(server = "vpn.example.org", username = "u"))
        val zed = ZedLink.build("❖ RDX ❖ Germany ⟫ IKEv2", ikev2)!!
        val ssh = "ssh://user:pw@ger.hosinrdx.ir:22#%E2%9D%96%20RDX%20%E2%9D%96%20Germany%20%E2%9F%AB%20SSH"
        val body = "vless://u@1.2.3.4:443?security=none#a\n$ssh\n$zed\n$line"
        val links = SubscriptionParser.extractLinks(body)
        assertEquals(4, links.size)
        val sshProfile = SubscriptionExtraLinks.toProfile(ssh, "1", 0L, "sub")!!
        assertTrue(sshProfile.isSsh)
        assertEquals("sub", sshProfile.subscriptionId)
        assertEquals("❖ RDX ❖ Germany ⟫ SSH", sshProfile.name)
        val zedProfile = SubscriptionExtraLinks.toProfile(zed, "2", 0L, "sub")!!
        assertTrue(zedProfile.isIkev2)
        assertEquals("sub", zedProfile.subscriptionId)
        assertTrue(SubscriptionExtraLinks.sameServer(zedProfile, zedProfile.copy(id = "3")))
        assertNull(SubscriptionExtraLinks.toProfile("vless://u@1.2.3.4:443", "4", 0L, "sub"))
    }

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
