package world.onecommon.ocw

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNull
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

    @Test fun rejectsQuorumWithoutCompleteCheckpoint() {
        val missingHash = NetworkConnector.NetworkStatus("quorum_verified", true, 3, 3, 1, 42, null)
        val missingHeight = NetworkConnector.NetworkStatus("quorum_verified", true, 3, 3, 1, null, "abc123")
        assertFalse(missingHash.usable)
        assertFalse(missingHeight.usable)
    }

    @Test fun onlyFreshMatchingQuorumIsUsable() {
        val verified = NetworkConnector.NetworkStatus("quorum_verified", true, 3, 3, 1, 42, "abc123")
        val insufficient = NetworkConnector.NetworkStatus("quorum_verified", true, 2, 3, 1, 42, "abc123")
        val unavailable = NetworkConnector.NetworkStatus("unavailable", false, 0, 0, null, null, null)
        val disconnected = NetworkConnector.NetworkStatus("quorum_verified", false, 3, 3, 1, 42, "abc123")
        assertTrue(verified.usable)
        assertFalse(insufficient.usable)
        assertFalse(unavailable.usable)
        assertFalse(disconnected.usable)
    }
}


class TrustedNodeConsensusTest {
    private fun status(epoch: Long, height: Long, hash: String) =
        NetworkConnector.NetworkStatus("quorum_verified", true, 3, 3, epoch, height, hash)

    @Test fun requiresDistinctTrustedNodesToAgreeOnExactCheckpoint() {
        val trusted = setOf("https://node-a.example", "https://node-b.example", "https://node-c.example")
        val result = TrustedNodeConsensus.evaluate(
            listOf(
                TrustedNodeConsensus.Observation("https://node-a.example", status(7, 100, "same")),
                TrustedNodeConsensus.Observation("https://node-b.example", status(7, 100, "same")),
                TrustedNodeConsensus.Observation("https://node-c.example", status(7, 101, "fork"))
            ),
            trusted,
            2
        )
        assertEquals(7L, result?.epoch)
        assertEquals(100L, result?.height)
        assertEquals("same", result?.valueHash)
        assertEquals(2, result?.agreeingOrigins?.size)
    }

    @Test fun rejectsInsufficientAgreementAndUntrustedOrigins() {
        val trusted = setOf("https://node-a.example", "https://node-b.example", "https://node-c.example")
        val result = TrustedNodeConsensus.evaluate(
            listOf(
                TrustedNodeConsensus.Observation("https://node-a.example", status(7, 100, "a")),
                TrustedNodeConsensus.Observation("https://node-b.example", status(7, 100, "b")),
                TrustedNodeConsensus.Observation("https://attacker.example", status(7, 100, "same"))
            ),
            trusted,
            2
        )
        assertNull(result)
    }

    @Test fun rejectsDuplicateObservationsFromOneOrigin() {
        val trusted = setOf("https://node-a.example", "https://node-b.example")
        val result = TrustedNodeConsensus.evaluate(
            listOf(
                TrustedNodeConsensus.Observation("https://node-a.example", status(7, 100, "same")),
                TrustedNodeConsensus.Observation("https://node-a.example/", status(7, 100, "same"))
            ),
            trusted,
            2
        )
        assertNull(result)
    }
}
