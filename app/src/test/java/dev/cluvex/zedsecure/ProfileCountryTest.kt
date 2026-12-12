package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.data.net.GeoLookup
import dev.cluvex.zedsecure.domain.config.ProfileCountry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 3.8.26: the country in our RDX config names wins over IP databases. */
class ProfileCountryTest {

    @Test
    fun rdxNamesMapToTheirRealCountry() {
        val cases = mapOf(
            "❖ RDX ❖ Germany ⟫ Reality" to "DE",
            "❖ RDX ❖ USA 2 ⟫ VMess" to "US",
            "❖ RDX ❖ USA ⟫ Shadowsocks" to "US",
            "❖ RDX ❖ Turkey ⟫ Trojan" to "TR",
            "❖ RDX ❖ Turkey 2 ⟫ gRPC" to "TR",
            "❖ RDX ❖ Sweden ⟫ VLESS 443" to "SE",
            "❖ RDX ❖ CF ⟫ Trojan" to "SE",
            "❖ RDX ❖ Netherlands ⟫ Reality" to "NL",
        )
        cases.forEach { (name, code) -> assertEquals(name, code, ProfileCountry.fromName(name)) }
    }

    @Test
    fun otherNamesAreLeftToTheLookup() {
        assertNull(ProfileCountry.fromName("My server"))
        assertNull(ProfileCountry.fromName("❖ RDX ❖ Atlantis ⟫ VLESS"))
        assertNull(ProfileCountry.fromName(""))
    }

    @Test
    fun cloudflareEdgeIpsAreRecognised() {
        assertTrue(GeoLookup.isCloudflareIp("104.21.3.4"))
        assertTrue(GeoLookup.isCloudflareIp("172.67.10.10"))
        assertTrue(GeoLookup.isCloudflareIp("2606:4700::1"))
        assertFalse(GeoLookup.isCloudflareIp("155.103.68.243"))
        assertFalse(GeoLookup.isCloudflareIp("51.20.171.107"))
        assertFalse(GeoLookup.isCloudflareIp("not-an-ip"))
    }
}
