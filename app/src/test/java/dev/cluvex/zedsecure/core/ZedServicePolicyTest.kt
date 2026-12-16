package dev.cluvex.zedsecure.core

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ZedServicePolicyTest {
    @Test fun uidCountersIgnoreUnsupportedSamplesAndRebaseAfterReset() {
        val counter = UidTrafficCounter()
        assertEquals(0L to 0L, counter.sample(100, 40))
        assertEquals(0L to 0L, counter.sample(150, -1))
        assertEquals(60L to 10L, counter.sample(160, 50))
        assertEquals(0L to 15L, counter.sample(2, 65))
        assertEquals(5L to 0L, counter.sample(7, 1))
        counter.reset()
        assertEquals(0L to 0L, counter.sample(200, 200))
    }

    @Test fun trafficUsesWholeWaitSecondsButAccumulatesRawBytes() {
        val traffic = SessionTraffic()
        assertEquals(TrafficSample(13, 7, 13, 7), traffic.record(13, 7, 500))
        assertEquals(TrafficSample(5, 2, 30, 15), traffic.record(17, 8, 3500))
    }

    @Test fun reconnectDelayDoublesUntilCappedAndResetsOnNetworkRecovery() {
        val delay = ReconnectBackoff()
        assertEquals(listOf(3000L, 6000L, 12000L, 24000L, 48000L, 60000L, 60000L),
            List(7) { delay.currentMs.also { delay.advance() } })
        delay.reset()
        assertEquals(3000L, delay.currentMs)
    }

    @Test fun failedWatchRegistrationDoesNotBlockRetriesWithoutNetworks() {
        assertFalse(waitForNetwork(watching = false, empty = true))
        assertTrue(waitForNetwork(watching = true, empty = true))
        assertFalse(waitForNetwork(watching = true, empty = false))
    }

    @Test fun underlyingNetworkRequiresADifferentNonInitialNetwork() {
        assertFalse(underlyingChanged(null, "wifi"))
        assertFalse(underlyingChanged("wifi", "wifi"))
        assertTrue(underlyingChanged("wifi", "mobile"))
    }

    @Test fun foregroundStartsOnlyForCommandsAndSystemRestores() {
        assertTrue(shouldForeground(VpnManager.CMD_START, false, false))
        assertTrue(shouldForeground(VpnManager.CMD_START_ACTIVE, false, false))
        assertTrue(shouldForeground(null, true, false))
        assertTrue(shouldForeground(null, false, true))
        assertFalse(shouldForeground(null, false, false))
        assertFalse(shouldForeground(VpnManager.CMD_STOP, false, false))
    }

    @Test fun notificationLabelsKeepChainOrderAndProxySuffix() {
        assertEquals("SSH → Tor", notificationProtocolLabel(
            VpnManager.KIND_CROSS_CHAIN, true, VpnManager.KIND_SSH, VpnManager.KIND_TOR,
        ))
        assertEquals("Xray · Proxy", notificationProtocolLabel(VpnManager.KIND_XRAY, true, null, null))
        assertEquals("Aether", notificationProtocolLabel(VpnManager.KIND_AETHER, true, null, null))
    }
}
