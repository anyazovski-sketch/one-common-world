package world.onecommon.ocw

import android.annotation.SuppressLint
import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.FrameLayout
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import org.json.JSONObject

/**
 * Android shell for the shared OCW web interface.
 * Native cryptographic operations remain in DeviceKeyVault; only public
 * descriptors, signed requests and verification results cross the JS bridge.
 */
class MainActivity : Activity() {
    private lateinit var vault: DeviceKeyVault
    private lateinit var webView: WebView
    private lateinit var rootView: FrameLayout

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
        try { vault.getOrCreate() } catch (_: Exception) { /* The ONE ID panel reports local storage errors. */ }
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

                override fun onPageFinished(view: WebView, url: String) {
                    super.onPageFinished(view, url)
                    if (isAllowedOcwUrl(url)) view.evaluateJavascript(INJECT_NATIVE_IDENTITY_PANEL, null)
                }
            }
        }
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
