package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.data.config.LayoutEntry
import dev.cluvex.zedsecure.data.config.LayoutPlanner
import dev.cluvex.zedsecure.data.config.RemoteLayout
import dev.cluvex.zedsecure.data.net.NamedExitCountry
import dev.cluvex.zedsecure.data.net.NetworkInfo
import dev.cluvex.zedsecure.domain.config.ProfileCountry
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.VpnProfile
import dev.cluvex.zedsecure.ui.components.ProtocolMark
import dev.cluvex.zedsecure.ui.components.ProtocolMarks
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 3.8.27-beta.2: flags everywhere, remote layout, Foxy apart, protocol marks. */
class Beta2Test {

    private fun p(id: String, name: String, ping: Int? = null, country: String? = null) = VpnProfile(
        id = id, name = name, protocol = "VLESS", address = "1.2.3.4", port = 443,
        transportLabel = "TCP", source = ProfileSource.Link("vless://x@1.2.3.4:443"), addedAt = 0L,
        lastPingMs = ping, countryCode = country,
    )

    private fun foxy(id: String, country: String) = VpnProfile(
        id = id, name = "Firefox $country", protocol = "Firefox", address = "edge.example", port = 2499,
        transportLabel = "MASQUE", source = ProfileSource.Foxy("edge.example", country), addedAt = 0L,
    )

    // ---- item 5: the home screen follows the config name ----

    @Test
    fun homeCountryFollowsTheConfigNameForEveryServer() {
        val wrongAnswer = NetworkInfo(countryCode = "US", country = "United States", city = "Ashburn")
        val cases = mapOf(
            "❖ RDX ❖ Turkey ⟫ Reality" to "TR",
            "❖ RDX ❖ Turkey 2 ⟫ gRPC" to "TR",
            "❖ RDX ❖ USA ⟫ Shadowsocks" to "US",
            "❖ RDX ❖ USA 2 ⟫ VMess" to "US",
            "❖ RDX ❖ Germany ⟫ Reality" to "DE",
            "❖ RDX ❖ Sweden ⟫ VLESS 443" to "SE",
            "❖ RDX ❖ CF ⟫ Trojan" to "SE",
        )
        cases.forEach { (name, code) ->
            val fixed = NamedExitCountry.apply(wrongAnswer, name, tunnelActive = true)
            assertEquals(name, code, fixed.countryCode)
            if (code != "US") assertNull(name, fixed.city)
        }
    }

    @Test
    fun homeCountryKeepsTheLookupWhenItCannotKnowBetter() {
        val info = NetworkInfo(countryCode = "NL", country = "Netherlands", city = "Amsterdam")
        assertEquals(info, NamedExitCountry.apply(info, "❖ RDX ❖ Germany ⟫ Reality", tunnelActive = false))
        assertEquals(info, NamedExitCountry.apply(info, "Firefox DE", tunnelActive = true))
        assertEquals(info, NamedExitCountry.apply(info, null, tunnelActive = true))
        val same = NetworkInfo(countryCode = "DE", country = "Germany", city = "Frankfurt")
        assertEquals("Frankfurt", NamedExitCountry.apply(same, "❖ RDX ❖ Germany ⟫ VLESS", true).city)
    }

    @Test
    fun foxyKeepsItsOwnCountryButNeverJoinsACountryGroup() {
        val f = foxy("f1", "US")
        assertEquals("US", ProfileCountry.of(f))
        assertNull(LayoutPlanner.groupCountry(f))
    }

    // ---- items 1 and 2: layout ----

    private val sample = listOf(
        p("t1", "❖ RDX ❖ Turkey ⟫ Reality", 60),
        p("t2", "❖ RDX ❖ Turkey ⟫ Trojan", 70),
        p("u1", "❖ RDX ❖ USA ⟫ Shadowsocks", 150),
        p("g1", "❖ RDX ❖ Germany ⟫ Reality", 80),
        p("g2", "❖ RDX ❖ Germany ⟫ VLESS", 90),
        p("k1", "❖ RDX ❖ Turkey 2 ⟫ Reality", 65),
        p("k2", "❖ RDX ❖ Turkey 2 ⟫ gRPC", 66),
        p("o1", "my own server", 40),
    ) + listOf(foxy("f1", "US"), foxy("f2", "DE"))

    @Test
    fun foxyIsASeparateSectionAndSinglesStayFlat() {
        val plan = LayoutPlanner.plan(sample)
        val foxySection = plan.filterIsInstance<LayoutEntry.Section>().single()
        assertEquals(RemoteLayout.KEY_FOXY, foxySection.key)
        assertEquals(listOf("f1", "f2"), foxySection.members.map { it.id })
        val groups = plan.filterIsInstance<LayoutEntry.Group>()
        assertEquals(setOf("TR", "DE", "TR-2"), groups.map { it.key }.toSet())
        assertTrue(groups.none { g -> g.members.any { it.isFoxy } })
        val singles = plan.filterIsInstance<LayoutEntry.Single>().map { it.profile.id }
        assertTrue("USA has one protocol, so it is not a dropdown", "u1" in singles)
        assertTrue("o1" in singles)
        // Every config appears exactly once.
        val all = plan.flatMap {
            when (it) {
                is LayoutEntry.Group -> it.members
                is LayoutEntry.Section -> it.members
                is LayoutEntry.Single -> listOf(it.profile)
            }
        }.map { it.id }
        assertEquals(sample.map { it.id }.sorted(), all.sorted())
        assertEquals("2", groups.first { it.key == "TR-2" }.suffix)
    }

    @Test
    fun remoteLayoutControlsOrderNamesHidingAndSections() {
        val layout = RemoteLayout.parse(
            """
            {"version":1,"order":["foxy","DE","singles"],"labels":{"DE":"آلمان ویژه"},
             "hide":["Turkey 2"],"rename":[{"match":"^my own server$","to":"سرور من"}],
             "sections":[{"id":"fast","title":"سریع","protocols":["Reality"],"flat":false}],
             "protocolOrder":["VLESS"],"someFutureField":true}
            """.trimIndent(),
        )
        assertNotNull(layout)
        layout!!
        val plan = LayoutPlanner.plan(sample, layout)
        assertTrue(plan.none { e -> e is LayoutEntry.Group && e.members.any { it.id.startsWith("k") } })
        assertEquals("foxy", plan.first().key)
        val fast = plan.filterIsInstance<LayoutEntry.Group>().first { it.key == "fast" }
        assertEquals(listOf("t1", "g1"), fast.members.map { it.id })
        assertEquals("سرور من", LayoutPlanner.displayName("my own server", layout))
        // Germany now only has VLESS left (Reality went to "fast"), so it is a single.
        assertTrue(plan.any { it is LayoutEntry.Single && it.profile.id == "g2" })
    }

    @Test
    fun brokenOrNewerLayoutFilesAreIgnored() {
        assertNull(RemoteLayout.parse("not json"))
        assertNull(RemoteLayout.parse(""))
        assertNull(RemoteLayout.parse("""{"version":99}"""))
        assertNotNull(RemoteLayout.parse("""{}"""))
        // A bad regular expression is skipped, never a crash.
        val bad = RemoteLayout(hide = listOf("(unclosed"))
        assertEquals(sample.size, LayoutPlanner.visible(sample, bad).size)
    }

    // ---- item 6: protocol marks ----

    @Test
    fun everyRdxProtocolHasItsMark() {
        val cases = mapOf(
            "❖ RDX ❖ Turkey ⟫ Reality" to ProtocolMark.Reality,
            "❖ RDX ❖ Turkey ⟫ VLESS" to ProtocolMark.Vless,
            "❖ RDX ❖ Turkey ⟫ VMess" to ProtocolMark.Vmess,
            "❖ RDX ❖ Turkey ⟫ Trojan" to ProtocolMark.Trojan,
            "❖ RDX ❖ Turkey ⟫ Shadowsocks" to ProtocolMark.Shadowsocks,
            "❖ RDX ❖ Turkey 2 ⟫ gRPC" to ProtocolMark.Grpc,
            "❖ RDX ❖ Germany ⟫ WG" to ProtocolMark.WireGuard,
            "❖ RDX ❖ Turkey ⟫ Gaming" to ProtocolMark.Gaming,
            "❖ RDX ❖ Turkey ⟫ IKEv2" to ProtocolMark.Ikev2,
            "❖ RDX ❖ Turkey ⟫ SSH" to ProtocolMark.Ssh,
            "❖ RDX ❖ Sweden ⟫ VLESS 443" to ProtocolMark.Vless,
        )
        cases.forEach { (name, mark) -> assertEquals(name, mark, ProtocolMarks.of(p("x", name))) }
        assertEquals(ProtocolMark.Foxy, ProtocolMarks.of(foxy("f", "US")))
    }
}
