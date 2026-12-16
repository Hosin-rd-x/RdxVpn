package dev.cluvex.zedsecure.entitlement

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EntitlementLeaseTest {
    @Test fun expiryUsesServerDeltaAndStartsAtRequestTime() {
        val lease = requireNotNull(EntitlementLease.issue(EntitlementReply(true, 1005, 1000), 3000))
        assertTrue(lease.allows(6999))
        assertFalse(lease.allows(7000)) // reserve one second for Unix timestamp rounding
        assertFalse(lease.allows(2999))
    }

    @Test fun longEntitlementsRequireFreshStatus() {
        val lease = requireNotNull(EntitlementLease.issue(EntitlementReply(true, Long.MAX_VALUE, 1000), 3000))
        assertEquals(303_000L, lease.endMs)
        assertTrue(lease.allows(302_999))
        assertFalse(lease.allows(303_000))
    }

    @Test fun inactiveInvalidOrAlreadyExpiredReplyCannotIssueLease() {
        assertNull(EntitlementLease.issue(EntitlementReply(false, 1100, 1000), 3000))
        assertNull(EntitlementLease.issue(EntitlementReply(true, 1000, 1000), 3000))
        assertNull(EntitlementLease.issue(EntitlementReply(true, 1001, 1000), 3000))
        assertNull(EntitlementLease.issue(EntitlementReply(true, 1000, -1), 3000))
        assertNull(EntitlementLease.issue(EntitlementReply(true, 1005, 1000), Long.MAX_VALUE))
    }
}
