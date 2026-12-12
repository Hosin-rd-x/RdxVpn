package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.data.assets.GeoCodeReader
import dev.cluvex.zedsecure.domain.config.AetherLink
import dev.cluvex.zedsecure.domain.config.AetherProfile
import dev.cluvex.zedsecure.domain.config.AetherPsiphonRemoval
import dev.cluvex.zedsecure.domain.config.GeoCodes
import dev.cluvex.zedsecure.domain.model.RoutingPresetType
import dev.cluvex.zedsecure.domain.model.RoutingPresets
import dev.cluvex.zedsecure.domain.model.RulesetPresets
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File
import java.util.zip.ZipFile

/** 3.8.27-beta.4: slim geo files + Aether's chained Psiphon removed. */
class Beta4Test {

    @Test
    fun oldChainedArgsBecomePlainAether() {
        val old = listOf(
            "--protocol", "masque", "--scan", "balanced", "--quick-reconnect",
            "--psiphon", "--psiphon-mode", "auto", "--psiphon-server-entries", "shipped-list",
            "--psiphon-region", "DE", "--psiphon-cdn-sets=cloudflare", "--psiphon-bind", "127.0.0.1:1821",
            "--ip", "v4",
        )
        assertEquals(
            listOf("--protocol", "masque", "--scan", "balanced", "--quick-reconnect", "--ip", "v4"),
            AetherPsiphonRemoval.strip(old),
        )
        assertEquals(listOf("--psiphon-only").let { AetherPsiphonRemoval.strip(it) }, emptyList<String>())
        val plain = listOf("--protocol", "wg", "--quick-reconnect")
        assertTrue(AetherPsiphonRemoval.strip(plain) === plain)
        val p = AetherProfile(method = "masque", args = old, displayName = "x")
        assertFalse(AetherPsiphonRemoval.strip(p).args.any { it.startsWith("--psiphon") })
    }

    @Test
    fun chainedLinkImportsWithoutPsiphon() {
        val parsed = AetherLink.parse(
            "aether://162.159.199.47:443?protocol=masque&scan=balanced&ip=v4&transport=h2&psiphon=chain&psiphon_mode=auto#Argo",
        )
        assertFalse(parsed.profile.args.any { it.startsWith("--psiphon") })
        assertTrue("--quick-reconnect" in parsed.profile.args)
    }

    /** Must match KEEP in tools/trim-geo.py. */
    private val slim = GeoCodes(
        site = setOf("private", "cn", "gfw", "greatfire", "google", "category-ir", "category-ru", "category-ads-all")
            .map { it.uppercase() }.toSet(),
        ip = setOf("ir", "private", "ru", "cn", "google", "telegram", "twitter", "netflix", "facebook", "fastly", "cloudflare")
            .map { it.uppercase() }.toSet(),
    )

    @Test
    fun everyBuiltInPresetFitsTheSlimFiles() {
        val all = RoutingPresetType.entries.flatMap { RoutingPresets.rules(it) } +
            RulesetPresets.all().flatMap { it.rules() } +
            listOf("ir", "cn", "ru").flatMap { RoutingPresets.forRegion(it) }
        assertEquals(emptyList<String>(), slim.missingIn(all))
    }

    @Test
    fun anotherCountryNeedsTheFullFiles() {
        val de = RoutingPresets.forRegion("de")
        assertEquals(listOf("geoip:de"), slim.missingIn(de))
    }

    /** In CI the trimmed zedcore.aar is in app/libs: its geo files must parse and hold every preset code. */
    @Test
    fun bundledSlimFilesParseAndHoldThePresetCodes() {
        val aar = listOf(File("libs/zedcore.aar"), File("app/libs/zedcore.aar")).firstOrNull { it.isFile }
        assumeTrue("zedcore.aar not present (local run)", aar != null)
        val dir = File(System.getProperty("java.io.tmpdir"), "beta4geo-${System.nanoTime()}").apply { mkdirs() }
        ZipFile(aar!!).use { z ->
            for (name in listOf("geoip.dat", "geosite.dat")) {
                val e = z.entries().asSequence().first { it.name.endsWith("assets/$name") }
                z.getInputStream(e).use { input -> File(dir, name).outputStream().use { input.copyTo(it) } }
                assertTrue("$name should be slim", File(dir, name).length() < 6_000_000)
            }
        }
        val codes = GeoCodeReader.read(dir)
        assertNotNull(codes)
        for (c in slim.site) assertTrue("geosite:$c", codes!!.hasSite(c))
        for (c in listOf("ir", "private", "ru", "cn", "google", "telegram", "twitter", "netflix")) {
            assertTrue("geoip:$c", codes!!.hasIp(c))
        }
        dir.deleteRecursively()
    }
}
