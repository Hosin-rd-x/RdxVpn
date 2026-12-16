package dev.cluvex.zedsecure.update

import dev.cluvex.zedsecure.domain.model.ConnectionState
import java.net.InetSocketAddress
import java.net.Proxy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Test

class BetaInstallerRoutingTest {
    @Test fun connectedTransferUsesLocalSocksWithFreshPoolEvenWhenPortIsReused() {
        val first = betaTransferClient(ConnectionState.Connected, 1819)
        val retry = betaTransferClient(ConnectionState.Connected, 1819)
        assertEquals(Proxy(Proxy.Type.SOCKS, InetSocketAddress("127.0.0.1", 1819)), first.proxy)
        assertNotSame(first.connectionPool, retry.connectionPool)
        assertFalse(first.followSslRedirects)
        val changed = betaTransferClient(ConnectionState.Connected, 1820)
        assertEquals(InetSocketAddress("127.0.0.1", 1820), changed.proxy?.address())
    }

    @Test fun noActiveSocksKeepsDefaultProxySelection() {
        assertNull(betaTransferClient(ConnectionState.Idle, 1819).proxy)
        assertNull(betaTransferClient(ConnectionState.Connecting, 1819).proxy)
        for (port in listOf(null, 0, -1, 65536)) {
            val client = betaTransferClient(ConnectionState.Connected, port)
            assertNull(client.proxy)
            assertFalse(client.followSslRedirects)
        }
    }
}
