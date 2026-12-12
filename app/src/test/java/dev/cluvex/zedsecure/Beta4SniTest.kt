package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.SniSpoofLink
import dev.cluvex.zedsecure.domain.config.SniSpoofProfile
import dev.cluvex.zedsecure.domain.config.SniSpoofRemoval
import dev.cluvex.zedsecure.domain.config.VpnProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 3.8.27-beta.4: SNI spoof removed; saved profiles and links become their plain config. */
class Beta4SniTest {

    private val vless = "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=none&type=tcp#inner"

    @Test
    fun savedSpoofProfileBecomesPlainAndKeepsRowState() {
        val spoof = VpnProfile.fromSniSpoof(
            SniSpoofProfile(link = vless, fakeSni = "www.example.com", cleanIp = "9.9.9.9"),
            id = "s1", addedAt = 42L, name = "My spoof",
        ).copy(lastPingMs = 120, countryCode = "DE", okCount = 3)
        val other = VpnProfile.fromLink("vless://u@5.6.7.8:443?security=none#o", id = "o1", addedAt = 1L)

        val out = SniSpoofRemoval.migrate(listOf(spoof, other))
        assertNotNull(out)
        out!!
        assertEquals(2, out.size)
        val p = out.first { it.id == "s1" }
        assertFalse(p.source is ProfileSource.SniSpoof)
        assertFalse(p.isSniSpoof)
        assertEquals("VLESS", p.protocol)
        assertEquals("1.2.3.4", p.address)
        assertEquals(443, p.port)
        assertEquals("My spoof", p.name)
        assertEquals(42L, p.addedAt)
        assertEquals(120, p.lastPingMs)
        assertEquals("DE", p.countryCode)
        assertEquals(3, p.okCount)
        assertTrue(out.first { it.id == "o1" } === other)
        // Second run: nothing left to migrate.
        assertNull(SniSpoofRemoval.migrate(out))
    }

    @Test
    fun unreadableSpoofProfileIsDropped() {
        val broken = VpnProfile.fromSniSpoof(
            SniSpoofProfile(link = "not a link", fakeSni = "x.com"), id = "b", addedAt = 0L, name = "b",
        )
        val out = SniSpoofRemoval.migrate(listOf(broken))
        assertNotNull(out)
        assertTrue(out!!.isEmpty())
    }

    @Test
    fun spoofLinkImportsUnderlyingConfig() {
        val link = SniSpoofLink.build(SniSpoofProfile(link = vless, fakeSni = "www.example.com"), "Shared")
        val (name, settings) = SniSpoofLink.parse(link)!!
        val p = SniSpoofRemoval.plainProfile(settings.link, "n1", 5L, name)
        assertNotNull(p)
        assertEquals("Shared", p!!.name)
        assertEquals("1.2.3.4", p.address)
        assertFalse(p.source is ProfileSource.SniSpoof)
    }
}
