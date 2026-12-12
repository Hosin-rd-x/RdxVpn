package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.ProfileCountry
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.ui.components.ProtocolMark
import dev.cluvex.zedsecure.ui.components.ProtocolMarks
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 3.8.27-beta.3: Foxy flags from Mozilla's country (never the Fastly "US"), real protocol marks. */
class Beta3Test {

    /** A Foxy relay as Hossein's phone had it: plain country name, Fastly host,
     *  and a wrongly learned "US". */
    private fun foxy(name: String, host: String, code: String? = null, learned: String? = "US", label: String = name) = VpnProfile(
        id = host, name = name, protocol = "Firefox", address = host, port = 2499,
        transportLabel = label, source = ProfileSource.Foxy(host, code), addedAt = 0L, countryCode = learned,
    )

    private fun link(name: String, protocol: String, transport: String) = VpnProfile(
        id = name, name = name, protocol = protocol, address = "1.2.3.4", port = 443,
        transportLabel = transport, source = ProfileSource.Link("x://"), addedAt = 0L,
    )

    @Test
    fun foxyFlagsComeFromTheCountryNotFromFastly() {
        val cases = mapOf(
            ("New Zealand" to "akl103.m1.fastly-masque.net") to "NZ",
            ("Colombia" to "skbo234.m1.fastly-masque.net") to "CO",
            ("Germany" to "muc139.m1.fastly-masque.net") to "DE",
            ("United States" to "us.m1.fastly-masque.net") to "US",
            ("Portugal" to "lis149.m1.fastly-masque.net") to "PT",
            ("Mexico" to "mmqt107.m1.fastly-masque.net") to "MX",
            ("Netherlands" to "ehrd229.m1.fastly-masque.net") to "NL",
            ("Finland" to "hel141.m1.fastly-masque.net") to "FI",
            ("Japan" to "rjtf770.m1.fastly-masque.net") to "JP",
            ("Norway" to "osl65.m1.fastly-masque.net") to "NO",
            ("Belgium" to "bru148.m1.fastly-masque.net") to "BE",
            ("Ireland" to "dub43.m1.fastly-masque.net") to "IE",
        )
        cases.forEach { (k, code) ->
            val p = foxy(k.first, k.second)
            assertEquals(k.first, code, ProfileCountry.fixed(p))
            assertEquals(k.first, code, ProfileCountry.of(p))
        }
    }

    @Test
    fun foxyHostAloneIsEnough() {
        // No country name and no Mozilla code: the location code in the host decides.
        listOf(
            "akl103.m1.fastly-masque.net" to "NZ", "skbo234.m1.fastly-masque.net" to "CO",
            "rjtf770.m1.fastly-masque.net" to "JP", "ehrd229.m1.fastly-masque.net" to "NL",
            "mmqt107.m1.fastly-masque.net" to "MX", "dub43.m1.fastly-masque.net" to "IE",
            "us.m1.fastly-masque.net" to "US", "nz-akl-wg-301" to "NZ", "gb-lon-wg-001" to "GB",
        ).forEach { (host, code) ->
            assertEquals(host, code, ProfileCountry.fixed(foxy("x", host, label = "Firefox")))
        }
    }

    @Test
    fun mozillaCodeWinsAndPersianNamesWork() {
        assertEquals("SE", ProfileCountry.of(foxy("Stockholm", "zzz1.m1.fastly-masque.net", code = "SE")))
        assertEquals("DE", ProfileCountry.fromCountryName("آلمان"))
        assertEquals("NL", ProfileCountry.fromCountryName("هلند"))
        assertEquals("NZ", ProfileCountry.fromCountryName("New Zealand"))
        assertEquals("TR", ProfileCountry.fromCountryName("Türkiye"))
        assertNull(ProfileCountry.fromCountryName("Japan fast"))
    }

    @Test
    fun onlyFoxyIgnoresTheLearnedCountry() {
        val plain = link("my server", "VLESS", "TCP").copy(countryCode = "FR")
        assertNull(ProfileCountry.fixed(plain))
        assertEquals("FR", ProfileCountry.of(plain))
        assertEquals("TR", ProfileCountry.of(link("❖ RDX ❖ Turkey ⟫ Reality", "VLESS", "TCP").copy(countryCode = "US")))
        assertTrue(ProfileCountry.isFoxyLike(foxy("x", "akl103.m1.fastly-masque.net")))
        assertFalse(ProfileCountry.isFoxyLike(plain))
    }

    @Test
    fun everyConfigGetsTheMarkOfItsOwnProtocol() {
        assertEquals(ProtocolMark.Foxy, ProtocolMarks.of(foxy("New Zealand", "akl103.m1.fastly-masque.net")))
        assertEquals(ProtocolMark.Reality, ProtocolMarks.of(link("a", "VLESS", "VLESS · TCP / REALITY")))
        assertEquals(ProtocolMark.Vless, ProtocolMarks.of(link("b", "VLESS", "VLESS · WS / TLS")))
        assertEquals(ProtocolMark.Vmess, ProtocolMarks.of(link("c", "VMESS", "VMess · WS")))
        assertEquals(ProtocolMark.Trojan, ProtocolMarks.of(link("d", "TROJAN", "Trojan · TCP / TLS")))
        assertEquals(ProtocolMark.Shadowsocks, ProtocolMarks.of(link("e", "SHADOWSOCKS", "Shadowsocks")))
        assertEquals(ProtocolMark.WireGuard, ProtocolMarks.of(link("f", "WIREGUARD", "WireGuard")))
        assertEquals(ProtocolMark.Hysteria, ProtocolMarks.of(link("g", "HYSTERIA", "Hysteria")))
        assertEquals(ProtocolMark.Warp, ProtocolMarks.of(link("h", "MASQUE", "MASQUE · WARP")))
        // A free-text name does not override the link.
        assertEquals(ProtocolMark.Vmess, ProtocolMarks.of(link("vless-germany", "VMESS", "VMess · WS")))
        // RDX names still decide.
        assertEquals(ProtocolMark.Ikev2, ProtocolMarks.of(link("❖ RDX ❖ Turkey ⟫ IKEv2", "IKEV2", "IKEv2")))
        assertEquals(ProtocolMark.Gaming, ProtocolMarks.of(link("❖ RDX ❖ Turkey ⟫ Gaming", "WIREGUARD", "WireGuard")))
        // Every mark is either a logo or a readable badge.
        ProtocolMark.entries.forEach { m ->
            val logo = m in setOf(ProtocolMark.WireGuard, ProtocolMark.Gaming, ProtocolMark.Foxy, ProtocolMark.Tor, ProtocolMark.OpenVpn, ProtocolMark.Warp)
            assertTrue(m.name, logo || !m.badge.isNullOrBlank())
        }
    }
}
