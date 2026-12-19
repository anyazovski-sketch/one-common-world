package world.onecommon.ocw

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NetworkConnectorTest {
    @Test fun acceptsOnlyExplicitHttpsNodeOrigins() {
        assertEquals(
            "https://node.example",
            NetworkConnector.normalizeBaseUrl("  https://node.example/  ")
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsMissingEndpoint() {
        NetworkConnector.normalizeBaseUrl("")
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsPlainHttpEndpoint() {
        NetworkConnector.normalizeBaseUrl("http://node.example")
    }

    @Test(expected = IllegalArgumentException::class)
    fun rejectsEndpointWithEmbeddedCredentials() {
        NetworkConnector.normalizeBaseUrl("https://user:pass@node.example")
    }

    @Test fun onlyFreshMatchingQuorumIsUsable() {
        val verified = NetworkConnector.NetworkStatus("quorum_verified", true, 3, 3, 1, 42)
        val insufficient = NetworkConnector.NetworkStatus("quorum_verified", true, 2, 3, 1, 42)
        val unavailable = NetworkConnector.NetworkStatus("unavailable", false, 0, 0, null, null)
        val disconnected = NetworkConnector.NetworkStatus("quorum_verified", false, 3, 3, 1, 42)
        assertTrue(verified.usable)
        assertFalse(insufficient.usable)
        assertFalse(unavailable.usable)
        assertFalse(disconnected.usable)
    }
}
