package dev.cluvex.zedsecure

import dev.cluvex.zedsecure.domain.config.ConfigParser
import dev.cluvex.zedsecure.domain.config.OvpnConfig
import dev.cluvex.zedsecure.domain.config.OvpnLink
import dev.cluvex.zedsecure.domain.config.ProfileSource
import dev.cluvex.zedsecure.domain.config.SubscriptionExtraLinks
import dev.cluvex.zedsecure.domain.config.SubscriptionParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** 3.8.27-beta.6: OpenVPN as a one-line ovpn:// subscription entry. */
class Beta6Test {

    // Same directive set as the RDX servers' TCP 1194 profiles; key material is dummy.
    private val ovpn = """
        client
        dev tun
        proto tcp
        remote fr.hosinrdx.ir 1194
        resolv-retry infinite
        nobind
        persist-key
        persist-tun
        remote-cert-tls server
        cipher AES-256-GCM
        auth SHA256
        verb 3
        <ca>
        -----BEGIN CERTIFICATE-----
        MIIBdummyCAdummyCAdummyCA
        -----END CERTIFICATE-----
        </ca>
        <cert>
        -----BEGIN CERTIFICATE-----
        MIIBdummyCERTdummyCERT
        -----END CERTIFICATE-----
        </cert>
        <key>
        -----BEGIN PRIVATE KEY-----
        MIIBdummyKEYdummyKEY
        -----END PRIVATE KEY-----
        </key>
        <tls-crypt>
        -----BEGIN OpenVPN Static key V1-----
        00112233445566778899aabbccddeeff
        -----END OpenVPN Static key V1-----
        </tls-crypt>
    """.trimIndent() + "\n"

    private val name = "❖ RDX ❖ France ⟫ OpenVPN"

    @Test
    fun lineRoundTrips() {
        val line = OvpnLink.build(name, ovpn)
        assertTrue(line.startsWith("ovpn://"))
        assertFalse(line.contains(' '))
        assertFalse(line.contains('\n'))
        val (n, text) = OvpnLink.parse(line)!!
        assertEquals(name, n)
        assertEquals(ovpn, text)
    }

    @Test
    fun subscriptionLineBecomesOpenVpnProfile() {
        val line = OvpnLink.build(name, ovpn)
        assertTrue(SubscriptionExtraLinks.handles(line))
        val p = SubscriptionExtraLinks.toProfile(line, "id1", 1L, "sub1")
        assertNotNull(p)
        p!!
        assertEquals(name, p.name)
        assertEquals("OPENVPN", p.protocol)
        assertEquals("fr.hosinrdx.ir", p.address)
        assertEquals(1194, p.port)
        assertEquals("sub1", p.subscriptionId)
        assertTrue(p.source is ProfileSource.SingBox)
        // Same profile as a .ovpn file import of the same text.
        val fromFile = OvpnConfig.toSingBoxFragment(ovpn, name = name)
        assertTrue((p.source as ProfileSource.SingBox).json.contains("openvpn-client"))
        assertTrue(fromFile.contains("openvpn-client"))
        // A refresh sees the same server, so it replaces instead of piling up.
        val again = SubscriptionExtraLinks.toProfile(line, "id2", 2L, "sub1")!!
        assertTrue(SubscriptionExtraLinks.sameServer(p, again))
    }

    @Test
    fun subscriptionBodyKeepsTheLineNextToOthers() {
        val body = listOf(
            "vless://00000000-0000-0000-0000-000000000000@fr.hosinrdx.ir:443?security=tls#a",
            OvpnLink.build(name, ovpn),
            "ssh://u,p,@fr.hosinrdx.ir:8022#b",
        ).joinToString("\n")
        val links = SubscriptionParser.extractLinks(body)
        assertEquals(3, links.size)
        assertTrue(OvpnLink.isOvpnLink(links[1]))
        // The whole body must not look like one .ovpn file (older versions check that first).
        assertFalse(OvpnConfig.looksLikeOvpn(body))
        // Older versions only kept lines they know; ovpn:// is not one of their link schemes.
        assertFalse(ConfigParser.isSupportedLink(links[1]))
    }

    @Test
    fun credentialPromptProfilesAreSkipped() {
        val needsLogin = ovpn.replace("verb 3\n", "verb 3\nauth-user-pass\n")
        assertNull(SubscriptionExtraLinks.toProfile(OvpnLink.build(name, needsLogin), "x", 0L, "s"))
    }

    @Test
    fun brokenLinesAreIgnored() {
        assertNull(OvpnLink.parse("ovpn://"))
        assertNull(OvpnLink.parse("ovpn://!!!notbase64#x"))
        assertNull(SubscriptionExtraLinks.toProfile("ovpn://aGVsbG8#x", "x", 0L, "s"))
    }
}
