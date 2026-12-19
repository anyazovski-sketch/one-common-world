package world.onecommon.ocw

import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Minimal fail-closed client for a configured OCW P2P node browser API.
 * Call from a worker/background thread. The endpoint must be explicitly supplied;
 * GitHub Pages is a static UI and is never assumed to be an API node.
 */
class NetworkConnector(baseUrl: String) {
    private val base: String = normalizeBaseUrl(baseUrl)

    data class Health(val healthy: Boolean, val nodeId: String?)

    data class NetworkStatus(
        val state: String,
        val networkConnected: Boolean,
        val matchingValidators: Int,
        val requiredQuorum: Int,
        val epoch: Long?,
        val height: Long?,
        val valueHash: String?
    ) {
        /** A healthy process or a stale snapshot alone can never authorize network actions. */
        val usable: Boolean
            get() = state == "quorum_verified" && networkConnected &&
                requiredQuorum > 0 && matchingValidators >= requiredQuorum &&
                epoch != null && height != null && !valueHash.isNullOrBlank()
    }

    fun health(): Health {
        val json = getJson("/health")
        return Health(
            healthy = json.optBoolean("ok", false),
            nodeId = json.optString("node_id").takeIf { it.isNotBlank() && it != "null" }
        )
    }

    /** Mirrors the node API's actual status schema; missing fields fail closed. */
    fun networkStatus(): NetworkStatus {
        val json = getJson("/v1/network/status")
        val bft = json.optJSONObject("bft")
        return NetworkStatus(
            state = json.optString("state", "unavailable"),
            networkConnected = json.optBoolean("network_connected", false),
            matchingValidators = json.optJSONArray("matching_validators")?.length() ?: 0,
            requiredQuorum = json.optInt("quorum", 0),
            epoch = bft?.optLong("epoch")?.takeIf { bft.has("epoch") && !bft.isNull("epoch") },
            height = bft?.optLong("height")?.takeIf { bft.has("height") && !bft.isNull("height") },
            valueHash = bft?.optString("value_hash")?.takeIf { !it.isNullOrBlank() && it != "null" }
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
            check(connection.contentType.orEmpty().lowercase().contains("application/json")) {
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
