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

    @Test fun onlyFreshQuorumStatusIsUsable() {
        val verified = NetworkConnector.NetworkStatus("quorum_verified", true, 1, 42)
        val unavailable = NetworkConnector.NetworkStatus("unavailable", false, null, null)
        val stale = NetworkConnector.NetworkStatus("quorum_verified", false, 1, 42)
        assertTrue(verified.usable)
        assertFalse(unavailable.usable)
        assertFalse(stale.usable)
    }
}
