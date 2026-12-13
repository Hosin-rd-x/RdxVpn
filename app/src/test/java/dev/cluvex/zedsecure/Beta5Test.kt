package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.core.VpnManager
import dev.cluvex.zedsecure.data.net.PingService
import dev.cluvex.zedsecure.domain.config.AetherHandshakeVia
import dev.cluvex.zedsecure.domain.config.AetherLink
import dev.cluvex.zedsecure.domain.config.AetherManualSettings
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** 3.8.27-beta.5: Aether 2.5.0 (handshake-via, NAT64), IKEv2 probe fix, geo seed fix. */
class Beta5Test {

    @After
    fun reset() {
        VpnManager.onDisconnected()
    }

    /** Works whether Gradle runs tests from the module or the repo root. */
    private fun repoFile(path: String): String =
        listOf(File(path), File("../$path")).first { it.isFile }.readText()

    private fun valueOf(args: List<String>, flag: String): String? {
        val i = args.indexOf(flag)
        return if (i >= 0) args.getOrNull(i + 1) else null
    }

    // ---- handshake-via ----

    @Test
    fun placeholderResolvesToRdxHelperOnH3() {
        val args = listOf("--protocol", "masque", "--ip", "both", "--h3",
            "--handshake-via", "rdx:SE", "--quick-reconnect")
        val (out, note) = AetherHandshakeVia.connectArgs(args)
        val via = valueOf(out, "--handshake-via")
        assertNotNull(via)
        assertTrue(via!!.startsWith("socks5://"))
        assertTrue(via.endsWith("@51.20.171.107:2086"))
        assertEquals(1, out.count { it == "--handshake-via" })
        assertFalse(out.contains("rdx:SE"))
        assertEquals("handshake via RDX SE", note)
        // Idempotent: a second pass (AetherBinary.start) keeps it as is.
        assertEquals(out, AetherHandshakeVia.connectArgs(out).first)
    }

    @Test
    fun turkeyHelperResolves() {
        val out = AetherHandshakeVia.connectArgs(
            listOf("--masque", "--h3", "--handshake-via", "rdx:tr"),
        ).first
        assertTrue(valueOf(out, "--handshake-via")!!.endsWith("@155.103.71.154:2086"))
    }

    @Test
    fun droppedWhereTheCoreWouldRefuseIt() {
        fun dropped(vararg a: String): Boolean {
            val out = AetherHandshakeVia.connectArgs(a.toList() + listOf("--handshake-via", "rdx:SE")).first
            return "--handshake-via" !in out
        }
        assertTrue("h2", dropped("--protocol", "masque", "--h2"))
        assertTrue("ipv6-only", dropped("--protocol", "masque", "--h3", "--ip", "v6"))
        assertTrue("-6", dropped("--masque", "--h3", "-6"))
        assertTrue("ipv6 peer", dropped("--masque", "--h3", "--peer", "[2606:4700::1]:443"))
        assertTrue("upstream", dropped("--masque", "--h3", "--upstream", "socks5://1.2.3.4:1080"))
        assertTrue("classic wg", dropped("--protocol", "wg"))
        assertTrue("warp = wg in 2.5.0", dropped("--protocol", "warp"))
        assertTrue("classic gool", dropped("--protocol", "gool", "--gool-classic"))
        assertFalse("modern gool", dropped("--protocol", "gool", "--h3"))
        assertFalse("mim h3", dropped("--protocol", "mim", "--h3"))
    }

    @Test
    fun regionValuesAreDroppedBecausePsiphonIsNotShipped() {
        val (out, note) = AetherHandshakeVia.connectArgs(listOf("--masque", "--h3", "--handshake-via", "DE"))
        assertFalse("--handshake-via" in out)
        assertTrue(note!!.contains("dropped"))
    }

    @Test
    fun ownProxyIsKeptAndRedacted() {
        val own = "socks5://me:secret@10.0.0.1:1080"
        val out = AetherHandshakeVia.connectArgs(listOf("--masque", "--h3", "--handshake-via", own)).first
        assertEquals(own, valueOf(out, "--handshake-via"))
        assertFalse(AetherHandshakeVia.redact(out).joinToString(" ").contains("secret"))
    }

    @Test
    fun noFlagMeansUntouched() {
        val args = listOf("--masque", "--h2", "--quick-reconnect")
        val (out, note) = AetherHandshakeVia.connectArgs(args)
        assertEquals(args, out)
        assertNull(note)
    }

    @Test
    fun editorStoresPlaceholderOnlyForH3Masque() {
        val h3 = AetherManualSettings(
            protocol = AetherManualSettings.PROTOCOL_MASQUE,
            transport = AetherManualSettings.TRANSPORT_H3,
            ipVersion = AetherManualSettings.IP_V4,
            handshakeVia = "rdx:SE",
        )
        assertEquals("rdx:SE", valueOf(h3.toArgs(), "--handshake-via"))
        // Round trip keeps it.
        assertEquals("rdx:SE", AetherManualSettings.fromArgs(h3.toArgs()).handshakeVia)

        val h2 = h3.copy(transport = AetherManualSettings.TRANSPORT_H2)
        assertFalse("--handshake-via" in h2.toArgs())
        assertTrue("--handshake-via" in h2.droppedOnSave())
        val v6 = h3.copy(ipVersion = AetherManualSettings.IP_V6)
        assertFalse("--handshake-via" in v6.toArgs())
    }

    @Test
    fun linkViaParam() {
        val p = AetherLink.parse("aether://162.159.198.2:443?protocol=masque&transport=h3&ip=v4&via=rdx-se#t")
        assertEquals("rdx:SE", valueOf(p.profile.args, "--handshake-via"))
        val bad = AetherLink.parse("aether://162.159.198.2:443?protocol=masque&via=rdx-xx#t")
        assertFalse("--handshake-via" in bad.profile.args)
    }

    // ---- NAT64 exit country ----

    @Test
    fun nat64OnlyForModernGool() {
        val gool = AetherManualSettings(
            protocol = AetherManualSettings.PROTOCOL_WG_OVER_MASQUE,
            transport = AetherManualSettings.TRANSPORT_H3,
            nat64 = "GB",
        )
        assertEquals("GB", valueOf(gool.toArgs(), "--nat64"))
        assertEquals("GB", AetherManualSettings.fromArgs(gool.toArgs()).nat64)
        assertFalse("--nat64" in gool.copy(nat64 = "").toArgs())
        val masque = gool.copy(protocol = AetherManualSettings.PROTOCOL_MASQUE)
        assertFalse("--nat64" in masque.toArgs())
        assertTrue("--nat64" in masque.droppedOnSave())
        assertEquals(listOf("NL", "GB", "FI", "US"), AetherHandshakeVia.NAT64_COUNTRIES)
    }

    @Test
    fun protocolWarpReadsAsWireGuard() {
        val s = AetherManualSettings.fromArgs(listOf("--protocol", "warp", "--scan", "balanced"))
        assertEquals(AetherManualSettings.PROTOCOL_WG, s.protocol)
        assertEquals("wg", valueOf(s.toArgs(), "--protocol"))
    }

    // ---- IKEv2 / non-Xray health probe ----

    @Test
    fun staleZedStopDoesNotClearIkev2Kind() {
        VpnManager.setActiveKind(VpnManager.KIND_IKEV2)
        VpnManager.onConnected("❖ RDX ❖ Turkey ⟫ IKEv2")
        val cleared = VpnManager.onDisconnectedFor({ VpnManager.isZedServiceKind(it) })
        assertFalse(cleared)
        assertEquals(VpnManager.KIND_IKEV2, VpnManager.activeKind.value)
        assertEquals(
            dev.cluvex.zedsecure.domain.model.ConnectionState.Connected,
            VpnManager.status.value.state,
        )
    }

    @Test
    fun staleZedStopDoesNotClearSstpOrFoxy() {
        for (k in listOf(VpnManager.KIND_SSTP, VpnManager.KIND_FOXY)) {
            VpnManager.setActiveKind(k)
            assertFalse(VpnManager.onDisconnectedFor({ VpnManager.isZedServiceKind(it) }))
            assertEquals(k, VpnManager.activeKind.value)
        }
    }

    @Test
    fun ownStopStillClears() {
        VpnManager.setActiveKind(VpnManager.KIND_XRAY)
        assertTrue(VpnManager.onDisconnectedFor({ VpnManager.isZedServiceKind(it) }))
        assertNull(VpnManager.activeKind.value)
        VpnManager.setActiveKind(VpnManager.KIND_IKEV2)
        assertTrue(VpnManager.onDisconnectedFor({ it == VpnManager.KIND_IKEV2 }))
        assertNull(VpnManager.activeKind.value)
    }

    @Test
    fun onlyRealXrayKindsAskTheXrayCore() {
        assertTrue(PingService.runsXrayCore(VpnManager.KIND_XRAY))
        assertTrue(PingService.runsXrayCore(VpnManager.KIND_CROSS_CHAIN))
        for (k in listOf(null, VpnManager.KIND_IKEV2, VpnManager.KIND_SSTP, VpnManager.KIND_FOXY,
            VpnManager.KIND_AETHER, VpnManager.KIND_OPENCONNECT, VpnManager.KIND_SSH)) {
            assertFalse("kind $k", PingService.runsXrayCore(k))
        }
    }

    @Test
    fun coreNilIsNotATrafficFault() {
        assertTrue(PingService.coreNotRunning("core instance is nil"))
        assertTrue(PingService.coreNotRunning("Core Instance Is Nil"))
        assertFalse(PingService.coreNotRunning("context deadline exceeded"))
        assertFalse(PingService.coreNotRunning(null))
    }

    @Test
    fun ikev2ClaimsKindBeforePlatformStart() {
        val src = repoFile("app/src/main/java/dev/cluvex/zedsecure/core/Ikev2Controller.kt")
        val start = src.indexOf("fun startProvisioned")
        val claim = src.indexOf("VpnManager.setActiveKind(VpnManager.KIND_IKEV2)", start)
        val platform = src.indexOf("startProvisionedVpnProfileSession()", start)
        assertTrue(claim in (start + 1) until platform)
        // Adopted sessions get the kind too.
        val resync = src.indexOf("fun resync")
        assertTrue(src.indexOf("VpnManager.setActiveKind(VpnManager.KIND_IKEV2)", resync) > resync)
    }

    // ---- geo seed ----

    @Test
    fun bundledGeoListHasNoUnshippedFile() {
        assertEquals(
            listOf("geoip.dat", "geosite.dat"),
            dev.cluvex.zedsecure.data.assets.GeoAssetsRepository.BUNDLED,
        )
    }

    // ---- version / core pin ----

    @Test
    fun aetherPinnedTo250() {
        val cores = repoFile("tools/cores.txt")
        assertTrue(Regex("""aether\s+CluvexStudio/Aether\s+v2\.5\.0""").containsMatchIn(cores))
        val getCores = repoFile("tools/get-cores.sh")
        assertTrue(getCores.contains("-C \"\$CACHE/aether-\$abi\" aether\n"))
        assertTrue(getCores.contains("rm -f \"\$jni/\$abi/libpsiphon-tunnel-core.so\""))
    }
}
