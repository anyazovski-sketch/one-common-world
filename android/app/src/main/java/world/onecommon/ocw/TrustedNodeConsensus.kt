package world.onecommon.ocw

/**
 * Evaluates read-only observations from an explicitly configured set of trusted HTTPS nodes.
 * A snapshot is accepted only when the configured minimum number of distinct origins report
 * the same BFT checkpoint (epoch, height and value hash), and each report independently
 * demonstrates its own validator quorum.
 *
 * This is a client-side consistency gate, not a replacement for BFT verification or
 * cryptographic node-identity pinning. Trusted origins must be provisioned out of band.
 */
object TrustedNodeConsensus {
    data class Observation(
        val origin: String,
        val status: NetworkConnector.NetworkStatus
    )

    data class VerifiedCheckpoint(
        val epoch: Long,
        val height: Long,
        val valueHash: String,
        val agreeingOrigins: Set<String>
    )

    fun evaluate(
        observations: List<Observation>,
        configuredOrigins: Set<String>,
        minimumAgreeingNodes: Int
    ): VerifiedCheckpoint? {
        require(configuredOrigins.isNotEmpty()) { "At least one trusted node must be configured." }
        require(minimumAgreeingNodes in 1..configuredOrigins.size) {
            "The trusted-node threshold must fit the configured node set."
        }
        val normalized = configuredOrigins.map { NetworkConnector.normalizeBaseUrl(it) }.toSet()
        require(normalized.size == configuredOrigins.size) { "Trusted node origins must be distinct." }

        val valid = observations.mapNotNull { observation ->
            val origin = runCatching { NetworkConnector.normalizeBaseUrl(observation.origin) }.getOrNull()
                ?: return@mapNotNull null
            val status = observation.status
            if (origin !in normalized || !status.usable) return@mapNotNull null
            val epoch = status.epoch ?: return@mapNotNull null
            val height = status.height ?: return@mapNotNull null
            val hash = status.valueHash?.takeIf { it.isNotBlank() } ?: return@mapNotNull null
            Triple(origin, Triple(epoch, height, hash), status)
        }

        // Count each configured origin once, even if duplicate observations are supplied.
        val groups = valid.groupBy { it.second }
        val winner = groups.entries
            .map { (checkpoint, entries) ->
                checkpoint to entries.map { it.first }.toSet()
            }
            .filter { (_, origins) -> origins.size >= minimumAgreeingNodes }
            .maxByOrNull { it.second.size }
            ?: return null

        return VerifiedCheckpoint(
            epoch = winner.first.first,
            height = winner.first.second,
            valueHash = winner.first.third,
            agreeingOrigins = winner.second
        )
    }
}
