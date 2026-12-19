package world.onecommon.ocw

import android.annotation.SuppressLint
import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.webkit.WebResourceRequest
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import org.json.JSONObject
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat

/**
 * Android shell for the shared OCW web interface.
 * The device key is generated and retained locally; no key controls are exposed
 * in the shared web interface.
 */
class MainActivity : Activity() {
    private lateinit var vault: DeviceKeyVault
    private lateinit var webView: WebView
    private lateinit var rootView: FrameLayout
    private val apiPreferences by lazy { getSharedPreferences("ocw-network", MODE_PRIVATE) }

    companion object {
        private const val OCW_HOST = "anyazovski-sketch.github.io"
        private const val OCW_PATH = "/one-common-world/"
        private const val HOME_URL = "https://anyazovski-sketch.github.io/one-common-world/"
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        vault = DeviceKeyVault(this)
        // Create the device identity once, locally, on first app launch. Existing keys are reused.
        try { vault.getOrCreate() } catch (_: Exception) { /* Key creation is retried on the next app launch. */ }
        window.statusBarColor = Color.rgb(245, 247, 242)
        window.navigationBarColor = Color.rgb(245, 247, 242)
        @Suppress("DEPRECATION")
        window.decorView.systemUiVisibility = android.view.View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR or
            android.view.View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR
        // Explicitly manage edge-to-edge insets on the root container. On targetSdk 35,
        // the app draws behind system bars unless their insets are applied by the app.
        WindowCompat.setDecorFitsSystemWindows(window, false)

        webView = WebView(this).apply {
            setBackgroundColor(Color.rgb(245, 247, 242))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.javaScriptCanOpenWindowsAutomatically = false
            settings.setSupportMultipleWindows(false)
            settings.mixedContentMode = android.webkit.WebSettings.MIXED_CONTENT_NEVER_ALLOW
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                    return !isAllowedOcwUrl(request.url.toString())
                }
            }
        }
        addJavascriptInterface(OcwJavascriptBridge(), "OCWAndroid")
        // Apply system-bar and display-cutout insets to a dedicated root container,
        // not to WebView itself. This keeps the complete web viewport below the status
        // bar on Android 15/16 devices that enforce edge-to-edge for targetSdk 35.
        rootView = FrameLayout(this).apply {
            setBackgroundColor(Color.rgb(245, 247, 242))
            addView(
                webView,
                FrameLayout.LayoutParams(
                    FrameLayout.LayoutParams.MATCH_PARENT,
                    FrameLayout.LayoutParams.MATCH_PARENT
                )
            )
        }
        ViewCompat.setOnApplyWindowInsetsListener(rootView) { view, windowInsets ->
            val bars = windowInsets.getInsets(WindowInsetsCompat.Type.systemBars())
            val cutout = windowInsets.getInsets(WindowInsetsCompat.Type.displayCutout())
            view.setPadding(
                0,
                maxOf(bars.top, cutout.top),
                0,
                bars.bottom
            )
            WindowInsetsCompat.CONSUMED
        }
        setContentView(rootView)
        ViewCompat.requestApplyInsets(rootView)
        if (savedInstanceState == null) webView.loadUrl(HOME_URL) else webView.restoreState(savedInstanceState)
    }


    /**
     * Narrow bridge for the trusted OCW Pages origin only. It exposes no key material,
     * signing primitive, bearer token or arbitrary HTTP proxy.
     */
    private inner class OcwJavascriptBridge {
        @JavascriptInterface
        fun getApiBaseUrl(): String = apiPreferences.getString("api_base_url", "").orEmpty()

        @JavascriptInterface
        fun setApiBaseUrl(value: String): String = try {
            val normalized = NetworkConnector.normalizeBaseUrl(value)
            apiPreferences.edit().putString("api_base_url", normalized).apply()
            JSONObject().put("ok", true).put("apiBaseUrl", normalized).toString()
        } catch (error: Exception) {
            JSONObject().put("ok", false)
                .put("error", error.message ?: "invalid_api_origin").toString()
        }

        @JavascriptInterface
        fun clearApiBaseUrl(): String {
            apiPreferences.edit().remove("api_base_url").apply()
            return JSONObject().put("ok", true).toString()
        }

        @JavascriptInterface
        fun getNetworkSnapshot(): String {
            val base = getApiBaseUrl()
            if (base.isBlank()) return JSONObject()
                .put("configured", false).put("usable", false)
                .put("reason", "API узла не настроен.").toString()
            return try {
                val connector = NetworkConnector(base)
                val health = connector.health()
                val status = runCatching { connector.networkStatus() }.getOrNull()
                if (status == null) {
                    JSONObject().put("configured", true).put("healthy", health.healthy)
                        .put("node_id", health.nodeId).put("usable", false)
                        .put("state", "unavailable")
                        .put("reason", "HTTP API доступен, но BFT-статус не получен.")
                        .toString()
                } else {
                    JSONObject()
                        .put("configured", true)
                        .put("healthy", health.healthy)
                        .put("node_id", health.nodeId)
                        .put("usable", status.usable)
                        .put("state", status.state)
                        .put("network_connected", status.networkConnected)
                        .put("matching_validators", status.matchingValidators)
                        .put("quorum", status.requiredQuorum)
                        .put("epoch", status.epoch)
                        .put("height", status.height)
                        .put("value_hash", status.valueHash)
                        .put("reason", if (status.usable) JSONObject.NULL else "Узел не подтвердил полный актуальный BFT-кворум.")
                        .toString()
                }
            } catch (error: Exception) {
                JSONObject().put("configured", true).put("healthy", false)
                    .put("usable", false).put("state", "unavailable")
                    .put("reason", error.message ?: "network_unavailable").toString()
            }
        }
    }

    private fun isAllowedOcwUrl(value: String): Boolean = try {
        val uri = android.net.Uri.parse(value)
        uri.scheme == "https" && uri.host == OCW_HOST && uri.path.orEmpty().startsWith(OCW_PATH)
    } catch (_: Exception) { false }

    override fun onSaveInstanceState(outState: Bundle) {
        webView.saveState(outState)
        super.onSaveInstanceState(outState)
    }

    @Deprecated("Deprecated in Android API; retained for compatibility with the current Activity base.")
    override fun onBackPressed() {
        if (::webView.isInitialized && webView.canGoBack()) webView.goBack() else super.onBackPressed()
    }

}
