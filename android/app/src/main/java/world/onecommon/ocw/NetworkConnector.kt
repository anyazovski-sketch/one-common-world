package world.onecommon.ocw

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Minimal fail-closed client for a configured OCW P2P node browser API.
 *
 * Call from a worker/background thread. The endpoint must be explicitly supplied
 * by the operator/user; this class never assumes GitHub Pages is an API node.
 * HTTPS is mandatory and redirects are disabled to prevent endpoint downgrade.
 */
class NetworkConnector(baseUrl: String) {
    private val base: String = normalizeBaseUrl(baseUrl)

    data class Health(val healthy: Boolean, val nodeId: String?)
    data class NetworkStatus(
        val state: String,
        val quorumVerified: Boolean,
        val epoch: Long?,
        val height: Long?
    ) {
        val usable: Boolean get() = state == "quorum_verified" && quorumVerified
    }

    fun health(): Health {
        val json = getJson("/health")
        return Health(
            healthy = json.optBoolean("ok", json.optBoolean("healthy", false)),
            nodeId = json.optString("node_id").takeIf { it.isNotBlank() && it != "null" }
        )
    }

    /** Returns the node's reported status; callers must require usable before trust decisions. */
    fun networkStatus(): NetworkStatus {
        val json = getJson("/v1/network/status")
        val state = json.optString("state", "unavailable")
        return NetworkStatus(
            state = state,
            quorumVerified = json.optBoolean("quorum_verified", false),
            epoch = json.optLong("epoch").takeIf { json.has("epoch") && !json.isNull("epoch") },
            height = json.optLong("height").takeIf { json.has("height") && !json.isNull("height") }
        )
    }

    private fun getJson(path: String): JSONObject {
        val connection = (URL(base + path).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            instanceFollowRedirects = false
            setRequestProperty("Accept", "application/json")
            setRequestProperty("Cache-Control", "no-store")
        }
        try {
            val code = connection.responseCode
            check(code in 200..299) { "OCW node returned HTTP $code for $path" }
            val contentType = connection.contentType.orEmpty()
            check(contentType.lowercase().contains("application/json")) {
                "OCW node returned a non-JSON response for $path"
            }
            val body = connection.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
            return JSONObject(body)
        } finally {
            connection.disconnect()
        }
    }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 5_000
        private const val READ_TIMEOUT_MS = 8_000

        internal fun normalizeBaseUrl(value: String): String {
            val trimmed = value.trim().trimEnd('/')
            require(trimmed.isNotEmpty()) { "OCW node API URL is not configured." }
            val url = URL(trimmed)
            require(url.protocol.equals("https", ignoreCase = true)) {
                "OCW node API must use HTTPS."
            }
            require(url.host.isNotBlank() && url.userInfo == null && url.query == null && url.ref == null) {
                "Invalid OCW node API origin."
            }
            require(url.path.isEmpty() || url.path == "/") {
                "Configure the OCW node API origin without a path."
            }
            return trimmed
        }
    }
}
