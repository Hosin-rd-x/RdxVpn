package dev.cluvex.zedsecure.entitlement

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class EntitlementWireTest {
    @Test fun onlyHttpsOriginIsAccepted() {
        assertEquals("https://beta.example:8443", EntitlementWire.origin("https://beta.example:8443/"))
        for (value in listOf("", "http://beta.example", "https://user@beta.example", "https://beta.example/path",
            "https://beta.example?x=1", "https://beta.example#x", "https://beta.example:99999")) {
            assertNull(value, EntitlementWire.origin(value))
        }
    }

    @Test fun parsesOnlyTypedStatusFields() {
        assertEquals(EntitlementReply(true, 120, 100), EntitlementWire.parse(
            """{"active":true,"expires_at":120,"server_time":100}""",
        ))
        for (value in listOf("{}", "[]", "<html>", """{"active":"true","expires_at":120,"server_time":100}""",
            """{"active":true,"expires_at":"120","server_time":100}""",
            """{"active":false,"expires_at":0,"server_time":-1}""")) {
            assertNull(value, EntitlementWire.parse(value))
        }
    }
}
