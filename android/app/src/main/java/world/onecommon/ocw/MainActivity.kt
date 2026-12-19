package world.onecommon.ocw

import android.annotation.SuppressLint
import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.SafeBrowsingResponse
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
            addJavascriptInterface(NativeOcwBridge(), "OCWAndroid")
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

    inner class NativeOcwBridge {
        @JavascriptInterface
        fun getDeviceStatus(): String = try {
            val descriptor = vault.publicDescriptor()
            JSONObject().put("ready", true)
                .put("device_id", descriptor.deviceId)
                .put("public_key", descriptor.publicKeyBase64Url)
                .put("fingerprint_sha256", descriptor.fingerprintSha256)
                .put("private_key_exported", false).toString()
        } catch (_: Exception) {
            JSONObject().put("ready", false)
                .put("message", "Локальный ключ устройства ещё не создан.")
                .put("private_key_exported", false).toString()
        }

        @JavascriptInterface
        fun createDeviceKey(): String = try {
            val descriptor = vault.getOrCreate()
            JSONObject().put("ready", true)
                .put("device_id", descriptor.deviceId)
                .put("public_key", descriptor.publicKeyBase64Url)
                .put("fingerprint_sha256", descriptor.fingerprintSha256)
                .put("private_key_exported", false).toString()
        } catch (error: Exception) {
            errorJson(error)
        }

        @JavascriptInterface
        fun createEnrollmentIntent(): String = try {
            val request = DeviceEnrollmentRequest(vault).create()
            JSONObject().put("ok", true)
                .put("protocol", request.protocol)
                .put("version", request.version)
                .put("device_id", request.deviceId)
                .put("device_signing_public_key", request.deviceSigningPublicKey)
                .put("nonce", request.nonce)
                .put("issued_at_epoch_seconds", request.issuedAtEpochSeconds)
                .put("signature", request.signature)
                .put("private_key_exported", false)
                .put("network_registered", false).toString()
        } catch (error: Exception) { errorJson(error) }

        @JavascriptInterface
        fun verifySignature(): String = try {
            val message = "OCW Android native signature self-test v1".toByteArray(Charsets.UTF_8)
            val signature = vault.sign(message)
            val valid = vault.verify(message, signature)
            val tamperedRejected = !vault.verify(
                "OCW Android native signature self-test v1 (tampered)".toByteArray(Charsets.UTF_8),
                signature
            )
            JSONObject().put("ok", valid && tamperedRejected)
                .put("signature_valid", valid)
                .put("tampered_message_rejected", tamperedRejected)
                .put("private_key_exported", false).toString()
        } catch (error: Exception) { errorJson(error) }

        private fun errorJson(error: Exception): String =
            JSONObject().put("ok", false).put("error", error.message ?: "native_operation_failed").toString()
    }

    private val INJECT_NATIVE_IDENTITY_PANEL = """
        (function () {
          if (document.getElementById('ocw-android-native-panel')) return;
          var host = document.querySelector('#view-identity .identity-screen');
          if (!host || !window.OCWAndroid) return;
          var panel = document.createElement('section');
          panel.id = 'ocw-android-native-panel';
          panel.className = 'side-card';
          panel.style.marginTop = '18px';
          panel.innerHTML =
            '<div class="tiny-label">ANDROID · ЛОКАЛЬНАЯ ЗАЩИТА</div>' +
            '<h2 style="margin:10px 0">Ключ устройства</h2>' +
            '<p>Криптографические операции выполняются на смартфоне. Приватный ключ не передаётся веб-интерфейсу или серверу.</p>' +
            '<div id="ocw-android-device-status" class="notice-box" role="status">Проверяем локальное хранилище…</div>' +
            '<div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:12px">' +
            '<button class="outline-button" type="button" id="ocw-android-create-key">Создать локальный ключ</button>' +
            '<button class="outline-button" type="button" id="ocw-android-sign-test">Проверить подпись</button>' +
            '<button class="primary-button" type="button" id="ocw-android-enrollment">Подготовить заявку устройства</button></div>' +
            '<pre id="ocw-android-result" style="white-space:pre-wrap;overflow-wrap:anywhere;font-size:11px;color:var(--muted);margin-top:12px"></pre>';
          host.appendChild(panel);
          var status = panel.querySelector('#ocw-android-device-status');
          var result = panel.querySelector('#ocw-android-result');
          function showDevice(value) {
            var d = JSON.parse(value);
            status.textContent = d.ready
              ? 'Локальный ключ готов. Device ID: ' + d.device_id + '. SHA-256: ' + d.fingerprint_sha256 + '. Приватный ключ не экспортируется.'
              : (d.message || d.error || 'Ключ пока не создан.');
          }
          showDevice(window.OCWAndroid.getDeviceStatus());
          panel.querySelector('#ocw-android-create-key').addEventListener('click', function () {
            var value = window.OCWAndroid.createDeviceKey();
            showDevice(value);
            result.textContent = value;
          });
          panel.querySelector('#ocw-android-sign-test').addEventListener('click', function () {
            var value = JSON.parse(window.OCWAndroid.verifySignature());
            result.textContent = value.ok
              ? 'Проверка Ed25519 пройдена. Подпись верна; изменённое сообщение отклонено.'
              : 'Ошибка проверки подписи: ' + (value.error || 'signature_check_failed');
          });
          panel.querySelector('#ocw-android-enrollment').addEventListener('click', function () {
            var value = JSON.parse(window.OCWAndroid.createEnrollmentIntent());
            result.textContent = value.ok
              ? 'Подписанная заявка подготовлена локально.\n\n' + JSON.stringify(value, null, 2) +
                '\n\nЭто ещё не регистрация ONE ID в сети.'
              : 'Не удалось подготовить заявку: ' + (value.error || 'enrollment_intent_failed');
          });
        })();
    """.trimIndent()
}
