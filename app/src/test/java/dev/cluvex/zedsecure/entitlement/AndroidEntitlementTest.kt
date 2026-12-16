package dev.cluvex.zedsecure.entitlement

import java.net.SocketTimeoutException
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class AndroidEntitlementTest {
    @Test fun timeoutKeepsOriginalLeaseAndTeardownDeadline() = runTest {
        assertLeaseSurvivesOnlyUntilDeadline(SocketTimeoutException())
    }

    @Test fun serviceUnavailableKeepsOriginalLeaseAndTeardownDeadline() = runTest {
        assertLeaseSurvivesOnlyUntilDeadline(EntitlementHttp.Rejected(503))
    }

    private fun TestScope.assertLeaseSurvivesOnlyUntilDeadline(failure: Exception) {
        val expiries = mutableListOf<Long?>()
        var calls = 0
        val gate = AndroidEntitlement(backgroundScope, { currentTime }, { expiries += it }) {
            if (calls++ == 0) active(65) else throw failure
        }
        gate.refresh()
        runCurrent()
        val lease = checkNotNull(gate.state.value.lease)
        var stopped = false
        gate.observeLoss(backgroundScope) { stopped = true }
        advanceTimeBy(60_000)
        runCurrent()
        assertEquals(2, calls)
        assertSame(lease, gate.state.value.lease)
        assertEquals(65L, gate.state.value.serverExpirySeconds)
        assertEquals(listOf(63_000L), expiries)
        assertFalse(gate.state.value.busy)
        assertFalse(stopped)
        advanceTimeBy(2_999)
        assertTrue(gate.allows())
        advanceTimeBy(1)
        runCurrent()
        assertFalse(gate.allows())
        assertTrue(stopped)
    }

    @Test fun explicitInactiveAfterAnOutageRevokesImmediately() = runTest {
        var calls = 0
        val gate = AndroidEntitlement(backgroundScope, { currentTime }, {}) {
            when (calls++) {
                0 -> active(1000)
                1 -> throw EntitlementHttp.Rejected(503)
                else -> EntitlementReply(false, 0, 100) to AndroidEntitlement.Notice.None
            }
        }
        gate.refresh()
        runCurrent()
        var stopped = false
        gate.observeLoss(backgroundScope) { stopped = true }
        advanceTimeBy(60_000)
        runCurrent()
        assertTrue(gate.allows())
        advanceTimeBy(5_000)
        runCurrent()
        assertNull(gate.state.value.lease)
        assertTrue(stopped)
    }

    @Test fun retriesBackOffWhileLockedAndResetAfterSuccess() = runTest {
        val calls = mutableListOf<Long>()
        val gate = AndroidEntitlement(backgroundScope, { currentTime }, {}) {
            calls += currentTime
            if (calls.size == 8) active(1000) else throw SocketTimeoutException()
        }
        gate.refresh()
        runCurrent()
        assertFalse(gate.allows())
        advanceTimeBy(1_000)
        gate.refresh()
        gate.resume()
        runCurrent()
        assertEquals(listOf(0L), calls)
        advanceTimeBy(254_000)
        runCurrent()
        assertEquals(listOf(0L, 5_000L, 15_000L, 35_000L, 75_000L, 135_000L, 195_000L, 255_000L), calls)
        assertTrue(gate.allows())
        advanceTimeBy(60_000)
        runCurrent()
        assertEquals(315_000L, calls.last())
        advanceTimeBy(5_000)
        runCurrent()
        assertEquals(320_000L, calls.last())
    }

    private fun active(expiry: Long) = EntitlementReply(true, expiry, 1) to AndroidEntitlement.Notice.None
}
